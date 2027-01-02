/*
 * A CONTACT'S DEVICES, as this node reaches them and is reached by them,
 * project.md sec 614: step 2b-ii of sec 610, laid out as
 * `node/contact_devices_wire.situ`.
 *
 * A pairing is one device to one host (`node/pair.h`), so delivering
 * between two users -- any device of the sender, any listed host of the
 * recipient, as the holder decided -- needs a session for every such pair.
 * None of them needs a card. A session is the device's agreement key
 * against the host's prekey, which X25519 makes the same from either end
 * (`node/provision.c`), so each side builds its own half from the other
 * side's PUBLIC prekey record: the host pairs the device as a sponsor
 * does (`fzn_node_pair`), the device builds its pairing from the host's
 * prekey. What has to cross is only who the keys are.
 *
 * AN ENTRY says: this prekey record's host is a device of the user whose
 * root is `owner`. It is that user's root itself, with no chain; or a key
 * the root's chain grants the estate's MEMBER capability -- the one the
 * remote hop checks, derived from the service and product and so the same
 * in every estate of the product -- and not any capability, since a user
 * grants its contacts capabilities too, and a contact is not a device.
 * A host's entry also carries where it is reached, as its own estate's
 * `net/address` says; a device that is only a sender carries none.
 *
 * WHAT IS NOT SIGNED: where a host is reached. The record is the device's
 * signature and the chain its owner's, but the address and port beside
 * them are signed by nobody (sec 764): they are vouched for by whoever
 * offered the entry -- the contact's own host, its owner checked, or a
 * member of this estate passing on one it kept. One moved misdirects
 * frames sealed for the device, which it alone can open: a delivery lost,
 * not one read.
 *
 * REVOCATIONS IN THE OTHER ESTATE, sec 776: its ROOT'S, carried here by
 * the messages at the end of this file and judged by
 * `fzn_contact_device_revoked`. A root acts for its estate alone at every
 * k (sec 403), so what it signed is the estate's decision whatever else this
 * node cannot see; votes of its members and admins, and of its other roots,
 * are not carried. The contact relation itself (`node/roster`) is what
 * stops a removed contact.
 *
 * Kept in persist slot FZN_PERSIST_CONTACT_DEVICE, one row per device keyed
 * by its key, as encoded. CORE: it decides whom this node pairs.
 */
#ifndef FZN_NODE_CONTACT_DEVICES_H
#define FZN_NODE_CONTACT_DEVICES_H

#include "../wire/cmd.h"
#include <stddef.h>
#include <stdint.h>

#include "../chain/chain.h"
#include "../chain/revocation.h"
#include "../chain/root_log.h"
#include "../persist/persist.h"
#include "../prekey/prekey.h"

#define FZN_CONTACT_DEVICE_VERSION 1u
#define FZN_CONTACT_DEVICE_ADDRESS_MAX 253u
/* THE ROOM A CALLER MAY START WITH, not a limit, sec 704: every contact's
 * devices together, thousands for a user with hundreds of contacts. Past
 * 128 the listing once failed, and delivery to every contact stopped with
 * nothing said. */
#define FZN_CONTACT_DEVICES_MAX 128u
#define FZN_CONTACT_DEVICE_HEAD_LEN (1u + FZN_PUBKEY_LEN + FZN_PREKEY_LEN_TOTAL)
#define FZN_CONTACT_DEVICE_MAX                                                                \
	(FZN_CONTACT_DEVICE_HEAD_LEN + 1u + FZN_CONTACT_DEVICE_ADDRESS_MAX + 2u + 1u            \
	 + FZN_CHAIN_MAX_HOPS * FZN_HOP_LEN)

typedef enum fzn_contact_device_err {
	FZN_CONTACT_DEVICE_OK = 0,
	FZN_CONTACT_DEVICE_ERR_MALFORMED = -1, /* a null, or a field out of range */
	FZN_CONTACT_DEVICE_ERR_SHAPE = -2,     /* bytes that are not an entry */
	FZN_CONTACT_DEVICE_ERR_REFUSED = -3,   /* its record or chain does not hold */
	FZN_CONTACT_DEVICE_ERR_STALE = -4,     /* the one kept has a newer record */
	FZN_CONTACT_DEVICE_ERR_ABSENT = -5,    /* none kept for that device */
	FZN_CONTACT_DEVICE_ERR_BACKEND = -6,   /* the store refused, or cannot list */
	FZN_CONTACT_DEVICE_ERR_ROOM = -7,      /* more kept than the caller's room */
	FZN_CONTACT_DEVICE_ERR_ANOTHERS = -8   /* another contact's, by its own word or a row that holds */
} fzn_contact_device_err_t;

const char *fzn_contact_device_err_str(fzn_contact_device_err_t err);

typedef struct fzn_contact_device {
	uint8_t owner[FZN_PUBKEY_LEN];
	/* The device's prekey record, as its device signed it. */
	uint8_t record[FZN_PREKEY_LEN_TOTAL];
	/* Where it is reached; `port` 0 and no address for a device that is
	 * not one. */
	char address[FZN_CONTACT_DEVICE_ADDRESS_MAX + 1u];
	size_t address_len;
	uint16_t port;
	/* The owner's chain to it for the member capability; none when it is
	 * the owner. */
	uint8_t hops[FZN_CHAIN_MAX_HOPS][FZN_HOP_LEN];
	size_t hop_count;
} fzn_contact_device_t;

/* The device's key: its prekey record's host. */
const uint8_t *fzn_contact_device_key(const fzn_contact_device_t *d);

fzn_contact_device_err_t fzn_contact_device_encode(const fzn_contact_device_t *d, uint8_t *out,
                                                   size_t cap, size_t *len);
fzn_contact_device_err_t fzn_contact_device_decode(const uint8_t *bytes, size_t len,
                                                   fzn_contact_device_t *out);

/* WHETHER `d` HOLDS: its record is signed by its host, and its host is its
 * owner with no chain, or the grantee of a chain from the owner for
 * `member` (the member capability) valid at `now`. REFUSED otherwise. */
fzn_contact_device_err_t fzn_contact_device_verify(const fzn_contact_device_t *d,
                                                   const fzn_sign_ops_t *sign,
                                                   const fzn_cap_id_t *member, uint64_t now);

/* WHETHER `d` HOLDS ON ITS OWN WORD, sec 1995: as `fzn_contact_device_verify`, but its
 * chain may begin at any key, the first hop's grantor, where the owner's will not do. So
 * says nothing of whether it is the owner's -- anybody can grant their own key's device a
 * chain and name another as its owner -- only that the entry is whole: what a stranger
 * handed a card goes by before it knows the owner's set, and keeps the device only once
 * that set vouches for it (`fzn_contact_estate_device_verify`). */
fzn_contact_device_err_t fzn_contact_device_verify_worded(const fzn_contact_device_t *d,
                                                          const fzn_sign_ops_t *sign,
                                                          const fzn_cap_id_t *member, uint64_t now);

/* KEEP `d`, verified by the caller: STALE when the record kept for that
 * device is newer; otherwise it replaces it, so an address or a chain
 * renewed under the same record is taken. */
fzn_contact_device_err_t fzn_contact_device_keep(const fzn_persist_ops_t *store,
                                                 const fzn_contact_device_t *d);

/* KEEP `d` AS SOMEBODY SAID IT, sec 2221. A CHAIN SAYS WHO GRANTS, NOT WHO IS GRANTED:
 * anybody signs one to any key, and copies that key's own prekey record beside it, so an
 * entry verifies for whoever names the device. The row is by the device's key alone, and
 * the last to offer it had it: a contact who named another's device had that person's
 * lines filed as their own. So a device kept for one contact goes to another only
 *
 *   - by its own word, `by_itself`: it offered the entry itself, over a session or under a
 *     signature its key made. A person who changed account on that device says so with it,
 *     and an older record than the one kept is no bar there;
 *   - or where `theirs` says the row kept holds no more: its owner stands here no longer,
 *     or its estate took the device out, or the chain has run out.
 *
 * And one that is itself a contact's first key is taken for another by its own word alone.
 * ANOTHERS otherwise, and the row stays. `theirs(ctx, root, held)`: whether `root` is a
 * contact standing here and, `held` not NULL, that entry still shows a device of theirs. */
fzn_contact_device_err_t fzn_contact_device_keep_shown(const fzn_persist_ops_t *store, const fzn_contact_device_t *d,
                                                       int by_itself,
                                                       int (*theirs)(void *ctx, const uint8_t root[FZN_PUBKEY_LEN],
                                                                     const fzn_contact_device_t *held),
                                                       void *ctx);

fzn_contact_device_err_t fzn_contact_device_get(const fzn_persist_ops_t *store,
                                                const uint8_t key[FZN_PUBKEY_LEN],
                                                fzn_contact_device_t *out);

/* Every device kept, in the store's order, walked (`fzn_persist_each`) into
 * `cap`: ROOM with `*count` the number kept when that is more, so the
 * caller can give room and list again, sec 704. BACKEND when the store will
 * not walk. */
fzn_contact_device_err_t fzn_contact_device_list(const fzn_persist_ops_t *store,
                                                 fzn_contact_device_t *out, size_t cap,
                                                 size_t *count);

/* Forget a device. ABSENT when none was kept. */
fzn_contact_device_err_t fzn_contact_device_remove(const fzn_persist_ops_t *store,
                                                   const uint8_t key[FZN_PUBKEY_LEN]);

/* A DEVICE DROPPED AS TAKEN OUT, sec 2032, in FZN_PERSIST_CONTACT_HEARD as it was kept:
 * its contact's estate's records said so, and they may be a thief's, who took the others
 * out while they were off. So it is still asked for those records, and offered nothing,
 * and kept again where the estate's own outcome puts it back -- else the records by which
 * the person won are heard by nobody here. The list as `fzn_contact_device_list`'s. */
fzn_contact_device_err_t fzn_contact_heard_keep(const fzn_persist_ops_t *store, const fzn_contact_device_t *d);
/* KEPT AS ANOTHER DEVICE OF THIS PERSON'S HAS IT, sec 2331: STALE where the one held here is
 * of a newer record, or of the same and stands by its bytes, so that two hosts that differ
 * come to hold the same one and hand it over no more. */
fzn_contact_device_err_t fzn_contact_heard_take(const fzn_persist_ops_t *store, const fzn_contact_device_t *d);
fzn_contact_device_err_t fzn_contact_heard_get(const fzn_persist_ops_t *store, const uint8_t key[FZN_PUBKEY_LEN],
                                               fzn_contact_device_t *out);
fzn_contact_device_err_t fzn_contact_heard_list(const fzn_persist_ops_t *store, fzn_contact_device_t *out, size_t cap,
                                                size_t *count);
/* ABSENT when none was heard. */
fzn_contact_device_err_t fzn_contact_heard_remove(const fzn_persist_ops_t *store, const uint8_t key[FZN_PUBKEY_LEN]);

/* ---- the messages, `node/contact_devices_wire.situ` ---------------------------
 *
 * Notes-sync's version byte and type space, after delivery's 28:
 *
 *   OFFER  29  one entry: a device of the asker's user, offered to a
 *              contact's host, which pairs it (a contact asks)
 *   TAKEN  30  whether it was taken
 *   QUERY  31  `from`, and whose: HOSTS, the answerer's estate's hosts (a
 *              contact asks); KEPT, the contact devices it keeps (a member
 *              asks, so what one member learned reaches the rest)
 *   LIST   32  `from`, how many, whether more follow, then each entry
 *              after a 16-bit length
 */
#define FZN_CONTACT_DEVICES_OFFER 29u
#define FZN_CONTACT_DEVICES_TAKEN 30u
#define FZN_CONTACT_DEVICES_QUERY 31u
#define FZN_CONTACT_DEVICES_LIST 32u
/* ASK ME NOW, sec 1856: what a host says to its contacts' hosts when its estate
 * takes a device back, which they learned up to a minute later. It says nothing
 * else: what is asked is judged as ever. A host before it answers nothing. */
#define FZN_CONTACT_DEVICES_NEWS 72u
#define FZN_CONTACT_DEVICES_NEWS_LEN 2u
/* TOLD, sec 2032: a record of the asked host's own estate's trusted set, as the asker
 * holds it, answered TAKEN. */
#define FZN_CONTACT_DEVICES_TOLD 73u
/* THE LISTING BY SUMS, sec 2140: QUERY and LIST, the asker saying what it holds. */
#define FZN_CONTACT_DEVICES_QUERY_IN 82u
#define FZN_CONTACT_DEVICES_LIST_IN 83u
/* LEVEL ASK and LEVEL, sec 2167: how much two builds that talk share, each saying its
 * own (`wire/level.h`). */
#define FZN_CONTACT_DEVICES_LEVEL_ASK 84u
#define FZN_CONTACT_DEVICES_LEVEL 85u
#define FZN_CONTACT_DEVICES_LEVEL_LEN 3u
/* A PERSON'S PICTURE, sec 2225: asked for, answered, and told of. Written and read by
 * `node/person_picture.h`. */
#define FZN_CONTACT_DEVICES_PICTURE_ASK 86u
#define FZN_CONTACT_DEVICES_PICTURE 87u
#define FZN_CONTACT_DEVICES_PICTURE_NEWS 88u
/* ONE CONTACT INTRODUCED TO ANOTHER, sec 2284: asked of the one who introduces them, brought
 * to the one asked for, and what either is answered. See `node/contact_meet.h`. */
#define FZN_CONTACT_DEVICES_MEET_ASK 89u
#define FZN_CONTACT_DEVICES_MEET_BRING 90u
#define FZN_CONTACT_DEVICES_MET 91u
#define FZN_CONTACT_DEVICES_HOSTS 0u
#define FZN_CONTACT_DEVICES_KEPT 1u
/* THE CONTACTS' DEVICES A MEMBER DROPPED AS TAKEN OUT, sec 2331, asked by a member. Their
 * estate's records say that a key is revoked; whose it was is in the entry alone, and a
 * contact may sign a revocation of any key there is (sec 2223). So a host let in since held
 * the records, and let the stolen phone in by a grant to its key. A host from before this
 * refuses the question. */
#define FZN_CONTACT_DEVICES_TAKEN_OUT 2u
#define FZN_CONTACT_DEVICES_QUERY_LEN 4u
#define FZN_CONTACT_DEVICES_LIST_HEAD_LEN 5u
#define FZN_CONTACT_DEVICES_TAKEN_LEN 3u
/* The largest answer a listing writes, and the reply an asker reads into:
 * two of the largest entries at least. */
#define FZN_CONTACT_DEVICES_REPLY_MAX 4096u

/* How a node asks another: send `request`, fill `reply`. Nonzero on an
 * answer. */
typedef int (*fzn_contact_devices_ask_t)(void *ctx, const uint8_t *request, size_t request_len,
                                         uint8_t *reply, size_t reply_cap, size_t *reply_len);

/* OFFER `d` through `ask`: 1 taken, 0 refused, -1 no answer. */
int fzn_contact_devices_offer(const fzn_contact_device_t *d, fzn_contact_devices_ask_t ask,
                              void *ctx);

/* THE OFFER'S TWO HALVES, for a caller that awaits the answer itself (sec
 * 636): the request, in a buffer of FZN_CONTACT_DEVICES_OFFER_MAX, and its
 * answer read as the offer above reads it. */
#define FZN_CONTACT_DEVICES_OFFER_MAX (2u + FZN_CONTACT_DEVICE_MAX)

int fzn_contact_devices_offer_request(const fzn_contact_device_t *d, uint8_t *request,
                                      size_t cap, size_t *request_len);

int fzn_contact_devices_offer_reply(const uint8_t *reply, size_t reply_len);

/* NEWS into `request`, FZN_CONTACT_DEVICES_NEWS_LEN: 1 when written. And NEWS
 * heard: the answer's length in `reply`, or 0 for anything else. */
int fzn_contact_devices_news(uint8_t *request, size_t cap);

/* TOLD, sec 2032: `record`, one of the trusted set of the estate the asked host is of, as
 * this host holds it of that contact -- told where this host finds that estate in a fight
 * (`fzn_contact_estate_in_doubt`), so its hosts hear what put them out. 0 when it does not
 * fit. The answer hands the record to `take`, 1 when it was new there, and says TAKEN; 0 for
 * anything that is not one. */
int fzn_contact_devices_told(const uint8_t *record, size_t record_len, uint8_t *request, size_t cap, size_t *request_len);
size_t fzn_contact_devices_told_answer(const uint8_t *request, size_t request_len,
                                       int (*take)(void *ctx, const uint8_t *record, size_t len), void *ctx, uint8_t *reply,
                                       size_t reply_cap);
size_t fzn_contact_devices_news_answer(const uint8_t *request, size_t request_len, uint8_t *reply, size_t reply_cap);

/* LEVEL ASK saying `level`, into `request`, FZN_CONTACT_DEVICES_LEVEL_LEN: 1 when written. */
int fzn_contact_devices_level_ask(uint8_t level, uint8_t *request, size_t cap, size_t *request_len);
/* A LEVEL ASK, answered LEVEL with `level`, the asker's own in `*its`: the answer's length,
 * or 0 for anything else. */
size_t fzn_contact_devices_level_answer(const uint8_t *request, size_t request_len, uint8_t level, uint8_t *its,
                                        uint8_t *reply, size_t reply_cap);
/* ITS ANSWER READ: the level said, 0 to 255; 0 as well for a host of before the message, which
 * refuses a type it does not know (denied, unsupported or malformed, or words that are no
 * STATUS); -1 for no answer, or for one that says nothing of it: a host that could not answer now. */
int fzn_contact_devices_level_reply(const uint8_t *reply, size_t reply_len);

/* AN OFFER, answered: `take` is handed the entry decoded -- not verified,
 * which is its to do -- and says whether it took it. 0 for anything that is
 * not an OFFER, so a caller dispatching on the first bytes falls through. */
size_t fzn_contact_devices_offer_answer(const uint8_t *request, size_t request_len,
                                        int (*take)(void *ctx, const fzn_contact_device_t *d),
                                        void *ctx, uint8_t *reply, size_t reply_cap);

/* WHOSE DEVICES `request` ASKS FOR, in either form, or -1 where it is no such question. */
int fzn_contact_devices_query_whose(const uint8_t *request, size_t request_len);

/* ASK FOR `whose` (HOSTS, KEPT or TAKEN OUT) through `ask`, page by page, handing each
 * entry decoded to `take` -- unverified, its to do. How many were handed
 * over, in `*count`; 0 when an answer did not come or did not read. */
int fzn_contact_devices_query(int whose, fzn_contact_devices_ask_t ask, void *ctx,
                              void (*take)(void *ctx, const fzn_contact_device_t *d),
                              void *take_ctx, size_t *count);

/* THE SAME QUERY AS STEPS, sec 636: begin writes the first page's request;
 * each step takes its answer -- NULL for none -- handing each device to
 * `take`, and writes the next page's or sets `*done`. 0 from a step on no
 * answer or nonsense, which ends it, as above. `count` is the struct's. A
 * reply may be FZN_CONTACT_DEVICES_REPLY_MAX bytes. */
#define FZN_CONTACT_DEVICES_BUCKETS_MAX 128u
#define FZN_CONTACT_DEVICES_BUCKET_DEVICES 4u
#define FZN_CONTACT_DEVICES_QUERY_IN_HEAD_LEN 9u
#define FZN_CONTACT_DEVICES_QUERY_IN_MAX (FZN_CONTACT_DEVICES_QUERY_IN_HEAD_LEN + FZN_CONTACT_DEVICES_BUCKETS_MAX * 16u)
#define FZN_CONTACT_DEVICES_LIST_IN_HEAD_LEN 12u
/* The largest LIST IN written: a dozen of the usual entries a page. */
#define FZN_CONTACT_DEVICES_LIST_IN_MAX 16384u

typedef struct fzn_contact_devices_querying {
	int whose, live;
	void (*take)(void *ctx, const fzn_contact_device_t *d);
	void *take_ctx;
	size_t from, count;
	/* BY SUMS, sec 2140: how many, 0 for a plain QUERY; and the sums of what
	 * this host holds. */
	uint32_t buckets;
	uint8_t sums[FZN_CONTACT_DEVICES_BUCKETS_MAX][16];
} fzn_contact_devices_querying_t;

int fzn_contact_devices_query_begin(fzn_contact_devices_querying_t *q, int whose,
                                    void (*take)(void *ctx, const fzn_contact_device_t *d),
                                    void *take_ctx, uint8_t *request, size_t cap,
                                    size_t *request_len);

int fzn_contact_devices_query_step(fzn_contact_devices_querying_t *q, const uint8_t *reply,
                                   size_t reply_len, uint8_t *request, size_t cap,
                                   size_t *request_len, int *done);

/* DEVICES AND WHAT EACH SUMS AS, sec 2140: `sums[i]` the first 16 bytes of the
 * hash of `at[i]` encoded, filled by `fzn_contact_devices_summed` (0 where one
 * would not encode or hash). */
typedef struct fzn_contact_devices_set {
	const fzn_contact_device_t *at;
	const uint8_t (*sums)[16];
	size_t n;
} fzn_contact_devices_set_t;

int fzn_contact_devices_summed(const fzn_contact_device_t *at, size_t n, const fzn_hash_ops_t *hash, uint8_t (*sums)[16]);

/* THE QUERY BEGUN BY SUMS: `held` what this host holds of it -- those of
 * `owner` alone where it is given -- so that what comes is what differs, no
 * device named twice by two hosts that agree, and no end at 255. Stepped by
 * `fzn_contact_devices_query_step`; a host that answers it with anything but
 * a LIST IN, one before it, is asked the plain QUERY in the same talk.
 * `request` holds FZN_CONTACT_DEVICES_QUERY_IN_MAX. */
int fzn_contact_devices_query_in_begin(fzn_contact_devices_querying_t *q, int whose, const fzn_contact_devices_set_t *held,
                                       const uint8_t *owner, void (*take)(void *ctx, const fzn_contact_device_t *d),
                                       void *take_ctx, uint8_t *request, size_t cap, size_t *request_len);

/* A QUERY IN, answered from what `set_of` gives for `whose` -- `first` for a
 * talk's first page, when it may list afresh -- 0 where it will not answer that.
 * 0 for anything that is not a QUERY IN. */
size_t fzn_contact_devices_query_in_answer(const uint8_t *request, size_t request_len,
                                           int (*set_of)(void *ctx, int whose, int first, fzn_contact_devices_set_t *out),
                                           void *ctx, uint8_t *reply, size_t reply_cap);

/* A QUERY, answered: `entry_at` fills the `i`th entry of what `whose`
 * asks for, 0 past the last. As many as fit from `from`, and whether more
 * follow. 0 for anything that is not a QUERY, or `whose` this answerer will
 * not answer -- `entry_at` is NULL for it. */
size_t fzn_contact_devices_query_answer(const uint8_t *request, size_t request_len,
                                        int (*hosts_at)(void *ctx, size_t i,
                                                        fzn_contact_device_t *out),
                                        int (*kept_at)(void *ctx, size_t i,
                                                       fzn_contact_device_t *out),
                                        int (*out_at)(void *ctx, size_t i,
                                                      fzn_contact_device_t *out),
                                        void *ctx, uint8_t *reply, size_t reply_cap);

/* ---- a contact's revocations, sec 776 -----------------------------------
 *
 * A DEVICE THE CONTACT REVOKED WAS STILL ONE LINES WENT TO: an entry was
 * never forgotten while its owner stood, so a stolen phone its owner cut
 * off kept receiving this user's lines, and kept speaking for the contact.
 *
 * WHAT CROSSES is the contact's ROOT'S signed records for the member
 * capability -- revocations and withdrawals, 242 bytes each and
 * self-authenticating -- asked of one of its hosts each round. A record is
 * taken only when its issuer is the contact asked about and its capability
 * the member one; it is admitted into a store of this node's for contacts'
 * records, whose admission handles stale copies, supersession and
 * withdrawals in any order (`chain/revocation.h`), and saved in slot
 * FZN_PERSIST_CONTACT_REVOCATION when the store holds exactly it.
 *
 * ONLY THE ROOT'S, because only the root's word is the estate's whatever
 * this node cannot see: at k above 1 a member's or an admin's vote counts
 * only with others, and another root's only while the contact's root set
 * names it, and neither the votes nor the set crosses. So nothing judged
 * here is a revocation the contact's estate did not make; what it may miss
 * is one the root did not sign.
 *
 * THE JUDGMENT, `fzn_contact_device_revoked`: a device falls when the
 * owner's live revocation names it, or names a key its chain passes through
 * with no line drawn -- a vote whose cut is zero trusts none of that key's
 * acts, its grants among them, so the device falls in its own estate too.
 * Under a cut, whether the grant lies before the line is the contact's act
 * log's to say, which does not cross, so that device is not judged here:
 * failing open there is what this node did before, and failing shut would
 * cut a device its own estate keeps.
 *
 * NUMBERED 57 AND 58 SINCE SEC 1005, and 49 and 50 before it: sec 776 gave
 * them 33 and 34, which `node/types.h` gives messages' HOLDS and HOLDING,
 * and sec 853 gave 49 to a CALL, which a host's relay hook answers before
 * this handler is asked -- so from 2026-11-03 every REVOKED, and with 51
 * a SESSION_ASK every ESTATE, was answered as a call refused, which the
 * asker reads as no page and passes over. `types_test` names the calls
 * now too.
 *
 *   REVOKED  57  `from` (32 bits): the root's records, from the `from`th --
 *                asked of a contact's host; or, asked of a member, the
 *                contacts' roots' records it saved (sec 780)
 *   RECORDS  58  `from` echoed, how many, whether more follow, then each
 *                record, FZN_REVOCATION_LEN bytes
 */
#define FZN_CONTACT_DEVICES_REVOKED 57u
#define FZN_CONTACT_DEVICES_RECORDS 58u
#define FZN_CONTACT_DEVICES_REVOKED_LEN 6u
#define FZN_CONTACT_DEVICES_RECORDS_HEAD_LEN 8u

/* THE QUERY AS STEPS, as the devices query is: begin writes the first
 * page's request; each step takes its answer, handing each record to
 * `take` -- not opened, nor checked, which is the taker's -- and writes the
 * next page's or sets `*done`. 0 from a step on no answer or nonsense. */
typedef struct fzn_contact_revoked_querying {
	int live;
	void (*take)(void *ctx, const uint8_t record[FZN_REVOCATION_LEN]);
	void *take_ctx;
	uint32_t from;
	size_t count;
} fzn_contact_revoked_querying_t;

int fzn_contact_revoked_query_begin(fzn_contact_revoked_querying_t *q,
                                    void (*take)(void *ctx,
                                                 const uint8_t record[FZN_REVOCATION_LEN]),
                                    void *take_ctx, uint8_t *request, size_t cap,
                                    size_t *request_len);

int fzn_contact_revoked_query_step(fzn_contact_revoked_querying_t *q, const uint8_t *reply,
                                   size_t reply_len, uint8_t *request, size_t cap,
                                   size_t *request_len, int *done);

/* A REVOKED QUERY, answered: `record_at` fills the `i`th record, 0 past the
 * last. As many as fit FZN_CONTACT_DEVICES_REPLY_MAX from `from`, and
 * whether more follow. 0 for anything that is not a REVOKED query. */
size_t fzn_contact_revoked_answer(const uint8_t *request, size_t request_len,
                                  int (*record_at)(void *ctx, size_t i,
                                                   uint8_t out[FZN_REVOCATION_LEN]),
                                  void *ctx, uint8_t *reply, size_t reply_cap);

/* TAKE ONE OF `owner`'s RECORDS into `revocations` -- this node's store for
 * contacts' records, single-rooted, quorum 1 -- and save it in `store`:
 * OK when the store now holds exactly it, saved, or holds a newer record for
 * its triple, so it was a stale copy; REFUSED when its issuer is not
 * `owner`, its capability not `member`, or it will not admit; ROOM when the
 * revocation store is full -- give it room (`fzn_revocation_store_use`) and
 * take it again; BACKEND when it is held and not saved. */
fzn_contact_device_err_t fzn_contact_revocation_take(fzn_revocation_store_t *revocations,
                                                     const fzn_persist_ops_t *store,
                                                     const uint8_t owner[FZN_PUBKEY_LEN],
                                                     const fzn_cap_id_t *member,
                                                     const uint8_t record[FZN_REVOCATION_LEN],
                                                     const fzn_sign_ops_t *sign,
                                                     const fzn_hash_ops_t *hash);

/* At start: every record saved, admitted again as its issuer's, into
 * `revocations`; how many in `*count`. ROOM when the store filled -- give it
 * room and load again, admission being idempotent. A row that will not
 * read or admit is passed over and counted in `*skipped`: these are other
 * estates' records, and one bad row must not keep this node from starting. */
fzn_contact_device_err_t fzn_contact_revocations_load(fzn_revocation_store_t *revocations,
                                                      const fzn_persist_ops_t *store,
                                                      const fzn_sign_ops_t *sign,
                                                      const fzn_hash_ops_t *hash, size_t *count,
                                                      size_t *skipped);

/* EVERY RECORD SAVED, sec 780, into `out`, `*count` of them: what a member
 * hands another that asks, so a member that never reached a contact still
 * drops the devices its root revoked. Each is the contact's root's own
 * signed record, so the asker checks it as it checks one from the contact.
 * ROOM with `*count` the number saved when that is more than `cap`; a row
 * that will not read is passed over. */
fzn_contact_device_err_t fzn_contact_revocations_list(const fzn_persist_ops_t *store,
                                                      const fzn_hash_ops_t *hash,
                                                      uint8_t (*out)[FZN_REVOCATION_LEN],
                                                      size_t cap, size_t *count);

/* WHETHER `d` FALLS by its owner's revocations in `revocations`, as the
 * section above judges. 0 for a device that is its owner, and for a store
 * that holds nothing of the owner's. */
int fzn_contact_device_revoked(const fzn_contact_device_t *d,
                               const fzn_revocation_store_t *revocations,
                               const fzn_cap_id_t *member);

/* ---- a contact's estate: its admins' and other roots' votes, sec 781 ------
 *
 * SEC 776 TOOK ONLY THE ROOT'S WORD, which is the estate's alone at any k.
 * A device its admins revoked by k votes, or another of its roots, stayed
 * reachable here. This carries what judging that takes, and builds the
 * contact's estate as this node can see it:
 *
 *   - ITS ROOT SET, from the root-adds and root-removes its roots signed,
 *     the contact's root as genesis (`chain/root_log.h`);
 *   - ITS k, the larger of what its roots' quorum settings resolve to and
 *     what its host says it holds -- a larger k revokes less;
 *   - ITS ADMINS, each by the admin chain a vote or confirmation shows and
 *     the k - 1 confirmations a non-root's grant needs (sec 414);
 *   - ITS VOTES, each admitted with its signer's chain.
 *
 * A store over these judges each device of the contact's as its own estate
 * does (`chain/revocation.h`), with one thing missing: the act log, which
 * decides what a removed root or a revoked key did before its line. Without
 * it nothing such a key did stands, so a removed root's votes and grants
 * count for nothing here -- votes lost, which errs open. A grant by a key
 * above the device is judged as sec 776 judges it: the device falls only
 * when every live vote against that key trusts none of its acts.
 *
 * EVERY DOUBT ERRS OPEN. Dropping a device its own estate keeps is the
 * failure this must not make; missing a revocation is what this node did
 * before sec 776.
 *
 *   ESTATE  59  `from` (32 bits): the answerer's estate records
 *   ITEMS   60  `from` echoed, how many, whether more follow, the k the
 *               answerer holds, then each item after a 16-bit length
 *
 * AN ITEM: its kind, its record after a 16-bit length, then its signer's
 * chain -- a count and that many hops.
 */
#define FZN_CONTACT_ESTATE_CHANGE 1u  /* a root-add, root-remove or quorum setting */
#define FZN_CONTACT_ESTATE_VOTE 2u    /* a revocation or withdrawal */
#define FZN_CONTACT_ESTATE_CONFIRM 3u /* an admin's confirmation of an admin grant */
/* A RECORD OF THE ESTATE'S TRUSTED SET, sec 1868, with every signature gathered and no
 * chain: some thirty in charge. One longer is not sent, and a contact goes on by the last
 * it had. SENT LAST, as a host of before it refuses the page it is on. */
#define FZN_CONTACT_ESTATE_TRUSTED 4u
#define FZN_CONTACT_ESTATE_RECORD_MAX 1536u
#define FZN_CONTACT_ESTATE_ITEM_MAX                                                           \
	(1u + 2u + FZN_REVOCATION_LEN + 1u + FZN_CHAIN_MAX_HOPS * FZN_HOP_LEN)
#define FZN_CONTACT_DEVICES_ESTATE 59u
#define FZN_CONTACT_DEVICES_ITEMS 60u
#define FZN_CONTACT_DEVICES_ESTATE_LEN 6u
#define FZN_CONTACT_DEVICES_ITEMS_HEAD_LEN 9u

typedef struct fzn_contact_estate_item {
	uint8_t kind;
	uint8_t record[FZN_CONTACT_ESTATE_RECORD_MAX];
	size_t record_len;
	/* The signer's chain: none for a root. */
	uint8_t hops[FZN_CHAIN_MAX_HOPS][FZN_HOP_LEN];
	size_t hop_count;
} fzn_contact_estate_item_t;

fzn_contact_device_err_t fzn_contact_estate_item_encode(const fzn_contact_estate_item_t *item,
                                                        uint8_t *out, size_t cap, size_t *len);
fzn_contact_device_err_t fzn_contact_estate_item_decode(const uint8_t *bytes, size_t len,
                                                        fzn_contact_estate_item_t *out);

/* THE QUERY AS STEPS, as the others are: each item handed to `take`,
 * decoded and not judged; the answerer's k kept in `k`, the largest any page
 * said. */
typedef struct fzn_contact_estate_querying {
	int live;
	void (*take)(void *ctx, const fzn_contact_estate_item_t *item);
	void *take_ctx;
	uint32_t from;
	size_t count;
	uint8_t k;
} fzn_contact_estate_querying_t;

int fzn_contact_estate_query_begin(fzn_contact_estate_querying_t *q,
                                   void (*take)(void *ctx, const fzn_contact_estate_item_t *item),
                                   void *take_ctx, uint8_t *request, size_t cap,
                                   size_t *request_len);

int fzn_contact_estate_query_step(fzn_contact_estate_querying_t *q, const uint8_t *reply,
                                  size_t reply_len, uint8_t *request, size_t cap,
                                  size_t *request_len, int *done);

/* AN ESTATE QUERY, answered: `item_at` fills the `i`th item, 0 past the
 * last; `k` is the answerer's. 0 for anything that is not one. */
size_t fzn_contact_estate_answer(const uint8_t *request, size_t request_len,
                                 int (*item_at)(void *ctx, size_t i,
                                                fzn_contact_estate_item_t *out),
                                 uint8_t k, void *ctx, uint8_t *reply, size_t reply_cap);

/* KEEP `item` for the contact `owner` in slot FZN_PERSIST_CONTACT_ESTATE,
 * once its record is the shape its kind says and signed by its signer:
 * REFUSED otherwise. Whether its signer had standing is judged when the
 * estate is built, not here. */
fzn_contact_device_err_t fzn_contact_estate_keep(const fzn_persist_ops_t *store,
                                                 const fzn_hash_ops_t *hash,
                                                 const fzn_sign_ops_t *sign,
                                                 const uint8_t owner[FZN_PUBKEY_LEN],
                                                 const fzn_contact_estate_item_t *item);

/* THE k `owner`'s host said it holds, kept in place of the last, with when
 * it was heard from the host (sec 782): this node's clock as it asked, or
 * the time a member passing it on had kept. */
fzn_contact_device_err_t fzn_contact_estate_keep_k(const fzn_persist_ops_t *store,
                                                   const fzn_hash_ops_t *hash,
                                                   const uint8_t owner[FZN_PUBKEY_LEN],
                                                   uint8_t k, uint64_t heard_ms);

/* ---- the estate's k as a root set it, sec 799 ------------------------------
 *
 * THE k A HOST SAYS IT HOLDS is only its own reading. A host behind its own
 * estate's journal -- one that has not yet pulled a root's change of k --
 * answers the k it held before, and the asker kept whichever k it heard
 * last (sec 782), so a stale host could raise a lowered k back and keep a
 * device the estate had revoked. Since sec 542 k is the estate's setting
 * `revocation/k`, signed by the root that set it, at a version that only
 * rises. So a host also answers that setting as it stands there, and the
 * asker keeps it per setter, the higher version replacing the lower. When
 * the contact's estate is built, the standing setting -- of a setter in
 * its root set, the higher version and then the greater setter winning, as
 * `state/setting.h` decides -- is its k, whatever any host said; a host's
 * word and the older quorum records decide only where no root's setting is
 * known, or where the one standing is a clear. A stale host's setting is
 * an older version and loses; a host older than this answers no page, and
 * nothing changes.
 *
 *   K_SETTING  63  nothing more (55 until sec 1064, the act log's own)
 *   K_SET      64  a 16-bit length, then the setting's bytes: none when
 *                  the host holds no root's setting of k
 */
#define FZN_CONTACT_DEVICES_K_SETTING 63u
#define FZN_CONTACT_DEVICES_K_SET 64u
#define FZN_CONTACT_DEVICES_K_SETTING_LEN 2u
#define FZN_CONTACT_DEVICES_K_SET_HEAD_LEN 4u

/* The request. 0 when it does not fit. */
int fzn_contact_estate_k_query(uint8_t *request, size_t cap, size_t *request_len);

/* THE ANSWER: `setting` (`setting_len` bytes, 0 for none) as this host
 * holds it. 0 for anything that is not the request, or no room. */
size_t fzn_contact_estate_k_answer(const uint8_t *request, size_t request_len,
                                   const uint8_t *setting, size_t setting_len, uint8_t *reply,
                                   size_t reply_cap);

/* THE ANSWER READ: 1 with `*setting` pointing into `reply` and its length,
 * 0 for none; 0 for a reply that is not one, a host older than this. */
int fzn_contact_estate_k_reply(const uint8_t *reply, size_t reply_len, const uint8_t **setting,
                               size_t *setting_len);

/* KEEP a root's setting of k for the contact `owner`: once it opens, signed
 * by its setter, as the estate cell `revocation/k` about `owner`, stating a
 * root's rank or none. Kept in place of the same setter's only when its
 * version is higher; OK when kept or passed over as older, REFUSED for
 * bytes that are not such a setting. Whether its setter is a root is judged
 * when the estate is built. */
fzn_contact_device_err_t fzn_contact_estate_keep_k_setting(const fzn_persist_ops_t *store,
                                                           const fzn_hash_ops_t *hash,
                                                           const fzn_sign_ops_t *sign,
                                                           const uint8_t owner[FZN_PUBKEY_LEN],
                                                           const uint8_t *setting, size_t len);

/* ---- passed on between members, sec 782 ----------------------------------
 *
 * A MEMBER THAT NEVER REACHED A CONTACT judged its devices by nothing of
 * the estate's -- or, given records and no k, at k 1, where one admin's vote
 * drops a device its estate keeps at the default 2. So members hand each
 * other slot FZN_PERSIST_CONTACT_ESTATE's rows as they are: the owner, then
 * an item or the k its host said. An item is taken as one from the contact's
 * host is, signed as its kind says; a k passed on replaces the one kept only
 * when it was heard from the host LATER. The first version let a member's k
 * only raise the one kept, and measured wrong at once: a member still
 * holding the k of 2 it heard before the contact lowered k to 1 raised the
 * host's fresh word back to 2 every round, and a device the contact's estate
 * had revoked stayed reachable. Our own devices' clocks are held close
 * (sec 719), which is what lets the times compare.
 *
 *   KEPT_ESTATE  53  `from` (32 bits): the asked member's rows
 *   KEPT_ROWS    54  `from` echoed, how many, whether more follow, then
 *                    each row after a 16-bit length
 */
#define FZN_CONTACT_DEVICES_KEPT_ESTATE 53u
#define FZN_CONTACT_DEVICES_KEPT_ROWS 54u
#define FZN_CONTACT_DEVICES_KEPT_ESTATE_LEN 6u
#define FZN_CONTACT_DEVICES_KEPT_ROWS_HEAD_LEN 8u
/* A ROW: an owner and an item, or an owner, the k kind and a k. */
#define FZN_CONTACT_ESTATE_ROW_MAX (FZN_PUBKEY_LEN + FZN_CONTACT_ESTATE_ITEM_MAX)

/* EVERY ROW KEPT, handed to `fn` as kept; `fn` returns 0 to stop. BACKEND
 * when the slot will not walk. */
fzn_contact_device_err_t fzn_contact_estate_each(const fzn_persist_ops_t *store,
                                                 const fzn_hash_ops_t *hash,
                                                 int (*fn)(void *ctx, const uint8_t *row,
                                                           size_t len),
                                                 void *ctx);

/* THE OWNER A ROW NAMES, its first FZN_PUBKEY_LEN bytes: NULL for a row too
 * short to be one. */
const uint8_t *fzn_contact_estate_row_owner(const uint8_t *row, size_t len);

/* TAKE A ROW A MEMBER PASSED ON, its owner already known to stand: an item
 * kept as `fzn_contact_estate_keep` keeps one, an act-log entry as
 * `fzn_contact_act_keep` does (`stream` the estate stream's number, sec
 * 783), a k only when heard later than the k kept, a root's setting of k
 * as `fzn_contact_estate_keep_k_setting` keeps one (sec 799). OK when kept
 * or when an older k or setting was passed over;
 * REFUSED for a row that is neither, or an item not signed. */
fzn_contact_device_err_t fzn_contact_estate_take_row(const fzn_persist_ops_t *store,
                                                     const fzn_hash_ops_t *hash,
                                                     const fzn_sign_ops_t *sign, uint32_t stream,
                                                     const uint8_t *row, size_t len);

/* THE ROWS' QUERY AS STEPS, and its answer, as the others: each row handed
 * to `take` as it came, unjudged. */
typedef struct fzn_contact_rows_querying {
	int live;
	void (*take)(void *ctx, const uint8_t *row, size_t len);
	void *take_ctx;
	uint32_t from;
	size_t count;
} fzn_contact_rows_querying_t;

int fzn_contact_rows_query_begin(fzn_contact_rows_querying_t *q,
                                 void (*take)(void *ctx, const uint8_t *row, size_t len),
                                 void *take_ctx, uint8_t *request, size_t cap,
                                 size_t *request_len);

int fzn_contact_rows_query_step(fzn_contact_rows_querying_t *q, const uint8_t *reply,
                                size_t reply_len, uint8_t *request, size_t cap,
                                size_t *request_len, int *done);

/* `row_at` fills the `i`th row into `out` (FZN_CONTACT_ESTATE_ROW_MAX),
 * its length in `*len`; 0 past the last. 0 for anything that is not a
 * KEPT_ESTATE query. */
size_t fzn_contact_rows_answer(const uint8_t *request, size_t request_len,
                               int (*row_at)(void *ctx, size_t i, uint8_t *out, size_t *len),
                               void *ctx, uint8_t *reply, size_t reply_cap);

/* ---- a contact's act log, sec 783 ----------------------------------------
 *
 * A VOTE DRAWS A LINE, and what a revoked key did before it still stands
 * (sec 496): a device a revoked admin granted before its line keeps its
 * standing in its own estate, and one granted after falls. Which side a
 * grant lies on is the key's act log's to say -- its estate stream, each
 * record naming the one before. Without it this node could judge neither,
 * and kept every such device. Now the contact's host hands over the act
 * log of every key a held cut names, as its journal holds it: the record
 * whole where held, the spine entry where the journal's window cut it.
 *
 * A RECORD IS CHECKED, A SPINE ENTRY IS NOT. A record kept here opens, is
 * signed by the key whose log it is, and its id is its hash. A spine entry
 * is three hashes, the host's word -- the same word the contact's own
 * members take from each other across the window (sec 552). So nothing is
 * concluded AGAINST a key from a spine entry:
 *
 *   - for a revoked key, an act stands unless the log from the cut to its
 *     first act is held in records and holds no such act: unknown stands,
 *     keeping what it granted;
 *   - for a removed root, an act counts only when found at or below the
 *     cut through records alone: unknown does not count, losing its vote.
 *
 * Both are the reading that drops nothing the contact's estate keeps.
 *
 * Kept in slot FZN_PERSIST_CONTACT_ESTATE beside the items, kind 0xfe, so
 * a member passes them on with the rest (sec 782).
 *
 *   ACTS         55  a key, then `from` (32 bits): its act log, from the
 *                    `from`th entry down from its head
 *   ACT_ENTRIES  56  `from` echoed, how many, whether more follow, then
 *                    each entry after a 16-bit length: 0 and a record, or
 *                    1 and a spine entry (id, prev, subject)
 */
#define FZN_CONTACT_DEVICES_ACTS 55u
#define FZN_CONTACT_DEVICES_ACT_ENTRIES 56u
#define FZN_CONTACT_DEVICES_ACTS_LEN (2u + FZN_PUBKEY_LEN + 4u)
#define FZN_CONTACT_DEVICES_ACT_ENTRIES_HEAD_LEN 8u
/* An act-log entry's largest bytes: a record, or a spine entry's three. */
#define FZN_CONTACT_ACT_MAX 1024u
#define FZN_CONTACT_ACT_SPINE_LEN (3u * 32u)

typedef struct fzn_contact_act {
	int spine;
	uint8_t bytes[FZN_CONTACT_ACT_MAX];
	size_t len;
} fzn_contact_act_t;

typedef struct fzn_contact_acts_querying {
	int live;
	uint8_t key[FZN_PUBKEY_LEN];
	void (*take)(void *ctx, const uint8_t key[FZN_PUBKEY_LEN], const fzn_contact_act_t *act);
	void *take_ctx;
	uint32_t from;
	size_t count;
} fzn_contact_acts_querying_t;

int fzn_contact_acts_query_begin(fzn_contact_acts_querying_t *q,
                                 const uint8_t key[FZN_PUBKEY_LEN],
                                 void (*take)(void *ctx, const uint8_t key[FZN_PUBKEY_LEN],
                                              const fzn_contact_act_t *act),
                                 void *take_ctx, uint8_t *request, size_t cap,
                                 size_t *request_len);

int fzn_contact_acts_query_step(fzn_contact_acts_querying_t *q, const uint8_t *reply,
                                size_t reply_len, uint8_t *request, size_t cap,
                                size_t *request_len, int *done);

/* AN ACTS QUERY, answered: `act_at` fills the `i`th entry of `key`'s log
 * down from its head, 0 past the last. 0 for anything that is not one. */
typedef struct fzn_contact_acts_kept fzn_contact_acts_kept_t;
size_t fzn_contact_acts_answer(const uint8_t *request, size_t request_len,
                               int (*act_at)(void *ctx, const uint8_t key[FZN_PUBKEY_LEN],
                                             size_t i, fzn_contact_act_t *out),
                               void *ctx, uint8_t *reply, size_t reply_cap);

/* A LOG AS LISTED, for `act_at`: its entries kept from the first page to the last, zeroed to
 * begin. ONE KEY'S AT A TIME, sec 2209: two contacts' hosts ask by turns, and a page of
 * one key's log was answered from the other's. So listed anew for a first page, and for a
 * key that is not the one kept. `list` hands each entry to `_add`, and 0 is no log. */
struct fzn_contact_acts_kept {
	fzn_contact_act_t *rows;
	size_t n, cap;
	int listed;
	uint8_t key[FZN_PUBKEY_LEN];
};
int fzn_contact_acts_kept_add(void *kept, int spine, const uint8_t *bytes, size_t len);
int fzn_contact_acts_kept_at(fzn_contact_acts_kept_t *kept,
                             int (*list)(void *ctx, const uint8_t key[FZN_PUBKEY_LEN], fzn_contact_acts_kept_t *kept),
                             void *ctx, const uint8_t key[FZN_PUBKEY_LEN], size_t i, fzn_contact_act_t *out);

/* KEEP ONE ENTRY of `key`'s act log for the contact `owner`: a record that
 * opens, is signed by `key` and is of its estate stream (`stream`); or a
 * spine entry as it came. REFUSED otherwise. */
fzn_contact_device_err_t fzn_contact_act_keep(const fzn_persist_ops_t *store,
                                              const fzn_hash_ops_t *hash,
                                              const fzn_sign_ops_t *sign,
                                              const uint8_t owner[FZN_PUBKEY_LEN],
                                              const uint8_t key[FZN_PUBKEY_LEN],
                                              uint32_t stream, const fzn_contact_act_t *act);

/* EVERY KEY A HELD CUT OF `owner`'s NAMES: the grantee of a vote drawing a
 * line, the root a removal draws one for -- whose act logs judging needs.
 * Into `out`, `*count` of them, distinct; ROOM with the count when more. */
fzn_contact_device_err_t fzn_contact_estate_cut_keys(const fzn_persist_ops_t *store,
                                                     const fzn_hash_ops_t *hash,
                                                     const uint8_t owner[FZN_PUBKEY_LEN],
                                                     uint8_t (*out)[FZN_PUBKEY_LEN], size_t cap,
                                                     size_t *count);

/* THE SAME, INTO A LIST GROWN TO FIT, sec 800: `*list` (room `*room`, NULL
 * and 0 to begin) grown with realloc as needed and kept by the caller
 * between calls, to be freed with free(); `*count` the keys. ROOM only
 * when it cannot grow. A contact's cut keys are few, but nothing bounds
 * them, and a fixed room asked the same first keys every round and never
 * the rest. */
fzn_contact_device_err_t fzn_contact_estate_cut_keys_all(const fzn_persist_ops_t *store,
                                                         const fzn_hash_ops_t *hash,
                                                         const uint8_t owner[FZN_PUBKEY_LEN],
                                                         uint8_t (**list)[FZN_PUBKEY_LEN],
                                                         size_t *room, size_t *count);

/* THE CONTACT'S ESTATE AS THIS NODE SEES IT, built from what is kept for
 * `owner` -- slot FZN_PERSIST_CONTACT_ESTATE and its root's records in
 * FZN_PERSIST_CONTACT_REVOCATION -- for judging its devices. Allocated;
 * NULL out of memory or with a store that will not walk. */
typedef struct fzn_contact_estate fzn_contact_estate_t;

fzn_contact_estate_t *fzn_contact_estate_open(const fzn_persist_ops_t *store,
                                              const uint8_t owner[FZN_PUBKEY_LEN],
                                              const fzn_cap_id_t *member,
                                              const fzn_cap_id_t *admin,
                                              const fzn_sign_ops_t *sign,
                                              const fzn_hash_ops_t *hash);

/* WHETHER `d`, a device of the estate's owner, falls in it, as the section
 * above judges. 0 for another owner's device and for the owner itself. */
int fzn_contact_estate_revoked(const fzn_contact_estate_t *e, const fzn_contact_device_t *d);

/* SINCE WHEN `d` IS OUT, sec 2051: the earliest time the estate's records that stand
 * revoked its key, or a key of its chain, or for its first host the owner's own, were
 * issued at -- each record's issuer's clock, as it signed it. 0 where none says: the
 * device may be out by other means, or not at all. */
uint64_t fzn_contact_estate_out_since(const fzn_contact_estate_t *e, const fzn_contact_device_t *d);

/* WHETHER `d` IS THE OWNER'S, BY THE ESTATE'S TRUSTED SET where its owner's chain will not
 * say, sec 1927: a chain from the first key is 8 hops at the most, so a device let in seven
 * computers on from the first was nobody's to a contact. Here a chain may begin at any device
 * the set has in charge now and with a say, and a device in charge needs none. Without a set,
 * or of another owner, it is `fzn_contact_device_verify`'s answer alone. */
fzn_contact_device_err_t fzn_contact_estate_device_verify(const fzn_contact_estate_t *e, const fzn_contact_device_t *d,
                                                          const fzn_sign_ops_t *sign, const fzn_cap_id_t *member,
                                                          uint64_t now);

/* WHETHER THE ESTATE TOOK BACK ITS OWN FIRST HOST, whose key is the name a contact
 * knows it by and which no chain grants, sec 1864: one it had put in charge revoked it, and
 * stands, or one of them put the first host out. So a first host that answers by putting the
 * other out is gone as well, and one merely no root any more is not. */
int fzn_contact_estate_first_gone(const fzn_contact_estate_t *e);

/* WHETHER ITS TRUSTED SET IS IN A FIGHT here, sec 2032: two changes each leave out who made
 * the other, so neither side has a say -- a stolen device that took the others out while
 * they were off, and the others that took it out, heard both. Inside the estate a host put
 * out by one side hears it and says which side it is on; this host tells it what it holds
 * (`fzn_contact_devices_told`), each record of the set by `fzn_contact_estate_trusted_at`,
 * NULL past the last. */
int fzn_contact_estate_in_doubt(const fzn_contact_estate_t *e);
size_t fzn_contact_estate_trusted_count(const fzn_contact_estate_t *e);
const uint8_t *fzn_contact_estate_trusted_at(const fzn_contact_estate_t *e, size_t i, size_t *len);

/* THE CONTACTS ABOUT WHOM THAT IS WORTH ASKING: each owner with a record kept that
 * revokes the owner itself, by a walk of the rows; one may be told twice. 0 for a store
 * that will not walk. Nearly always none, so a host of many contacts builds nobody's
 * estate to learn it. */
int fzn_contact_estate_first_named(const fzn_persist_ops_t *store, void (*named)(void *ctx, const uint8_t owner[FZN_PUBKEY_LEN]),
                                   void *ctx);

/* The estate's k as built: what a test asks. */
uint8_t fzn_contact_estate_k(const fzn_contact_estate_t *e);

void fzn_contact_estate_close(fzn_contact_estate_t *e);

/* ---- lines told back, sec 2043 ---------------------------------------------------------
 *
 * A thief on a device of a contact's writes to this host in its person's name. Their own
 * devices take nothing from it once it is out, so only this host holds those lines, and the
 * person cannot say they were not theirs. So each line a contact's device delivers is noted
 * with that device, and once the contact's estate takes the device out, the lines it filed
 * from it are told to the contact's hosts that stand, newest first, until one answers that a
 * line of the person's own holds that id -- the device's stream was theirs up to there, and
 * taken in in order -- or the conversation ends. They keep each as sent from a device taken
 * out, never as their own. */

/* LINE_TOLD and LINE_TAKEN, `node/contact_devices_wire.situ`. */
#define FZN_CONTACT_DEVICES_LINE_TOLD 74u
#define FZN_CONTACT_DEVICES_LINE_TAKEN 75u
#define FZN_CONTACT_DEVICES_LINE_TAKEN_LEN 19u
#define FZN_CONTACT_DEVICES_LINE_TOLD_MAX (2u + 32u + 16u + 8u + 2u + 512u)
/* What became of a line told, as LINE_TAKEN says: node/messages.h's TOLD outcomes. */
#define FZN_CONTACT_LINE_REFUSED 0u
#define FZN_CONTACT_LINE_FILED 1u
#define FZN_CONTACT_LINE_OWN 2u
#define FZN_CONTACT_LINE_MARKED 3u

/* WHICH DEVICE DELIVERED `contact`'s LINE `id` HERE, and when this host filed it, in ms: kept
 * in FZN_PERSIST_LINE_FROM under a hash of the two. 1 kept or found, 0 not. */
int fzn_contact_line_from_keep(const fzn_persist_ops_t *store, const fzn_hash_ops_t *hash, const uint8_t contact[FZN_PUBKEY_LEN],
                               const uint8_t id[16], const uint8_t device[FZN_PUBKEY_LEN], uint64_t filed_ms);
int fzn_contact_line_from_get(const fzn_persist_ops_t *store, const fzn_hash_ops_t *hash, const uint8_t contact[FZN_PUBKEY_LEN],
                              const uint8_t id[16], uint8_t device[FZN_PUBKEY_LEN], uint64_t *filed_ms);

/* HOW FAR A DEVICE TAKEN OUT HAS BEEN TOLD OF: done once told whole; how many lines were
 * taken; and the place in the conversation of the last line taken, newest first, as
 * `fzn_messages_place_t` holds one (`begun` 0: from the newest). Kept in
 * FZN_PERSIST_LINE_FROM under a hash of the device; none kept reads as all zero. */
typedef struct fzn_contact_lines_told {
	int done;
	uint32_t told;
	int begun;
	uint64_t at;
	uint8_t device[FZN_PUBKEY_LEN];
	uint64_t seq;
} fzn_contact_lines_told_t;

int fzn_contact_lines_told_get(const fzn_persist_ops_t *store, const fzn_hash_ops_t *hash, const uint8_t device[FZN_PUBKEY_LEN],
                               fzn_contact_lines_told_t *out);
int fzn_contact_lines_told_put(const fzn_persist_ops_t *store, const fzn_hash_ops_t *hash, const uint8_t device[FZN_PUBKEY_LEN],
                               const fzn_contact_lines_told_t *t);
/* FORGOTTEN, for a device kept again: taken out a second time, it is told of from the newest
 * once more. 1 gone, or never kept. */
int fzn_contact_lines_told_forget(const fzn_persist_ops_t *store, const fzn_hash_ops_t *hash, const uint8_t device[FZN_PUBKEY_LEN]);

/* LINE_TOLD into `request` (FZN_CONTACT_DEVICES_LINE_TOLD_MAX): 1 when written. */
int fzn_contact_devices_line_told(const uint8_t device[FZN_PUBKEY_LEN], const uint8_t id[16], uint64_t stime, const char *text,
                                  size_t len, uint8_t *request, size_t cap, size_t *request_len);
/* A LINE_TOLD, answered: `take` is handed the device, the line's id, its time and its text, and
 * says what became of it (FZN_CONTACT_LINE_*). 0 for anything that is not one. */
size_t fzn_contact_devices_line_told_answer(const uint8_t *request, size_t request_len,
                                            uint8_t (*take)(void *ctx, const uint8_t device[FZN_PUBKEY_LEN], const uint8_t id[16],
                                                            uint64_t stime, const char *text, size_t len),
                                            void *ctx, uint8_t *reply, size_t reply_cap);
/* LINE_TAKEN read: the outcome for the line `id`, or -1 for anything else -- a host before
 * this, which answers something else or nothing. */
int fzn_contact_devices_line_taken_reply(const uint8_t *reply, size_t reply_len, const uint8_t id[16]);

/* ---- two devices answering as one key, a friend the only third, sec 2064 ---------------
 *
 * A person with one device restores its backup on another while the first still runs. No
 * device of theirs holds the line the two fork against; a friend's host hears both, as each
 * talks to it. So each host shows each contact's host its own head every round (LINE_SHOW),
 * and is shown back the head last shown there as its key (LINE_SEEN); a record of its own key
 * it never held, it says so (LINE_UNHELD, answered TAKEN). `node/twin.h` judges, on both. */

/* LINE_SHOW, LINE_SEEN and LINE_UNHELD, `node/contact_devices_wire.situ`. */
#define FZN_CONTACT_DEVICES_LINE_SHOW 76u
#define FZN_CONTACT_DEVICES_LINE_SEEN 77u
#define FZN_CONTACT_DEVICES_LINE_UNHELD 78u
#define FZN_CONTACT_DEVICES_LINE_RECORD_MAX 700u
#define FZN_CONTACT_DEVICES_LINE_MAX (2u + 2u + FZN_CONTACT_DEVICES_LINE_RECORD_MAX)
#define FZN_CONTACT_DEVICES_LINE_UNHELD_LEN (2u + 32u)

/* LINE_SHOW of `record` into `request`: 1 when written. */
int fzn_contact_devices_line_show(const uint8_t *record, size_t record_len, uint8_t *request, size_t cap,
                                  size_t *request_len);
/* A LINE_SHOW, answered LINE_SEEN: `seen` is handed the record shown and writes the one shown
 * before into `prev` (`cap` bytes), its length into `*prev_len`, 0 for none. 0 for anything
 * that is not one. */
size_t fzn_contact_devices_line_show_answer(const uint8_t *request, size_t request_len,
                                            void (*seen)(void *ctx, const uint8_t *record, size_t len, uint8_t *prev,
                                                         size_t cap, size_t *prev_len),
                                            void *ctx, uint8_t *reply, size_t reply_cap);
/* LINE_SEEN read: 1 with the record shown back (`*record_len` 0 for none, `*record` into the
 * reply); 0 for anything else, a host before this. */
int fzn_contact_devices_line_seen_reply(const uint8_t *reply, size_t reply_len, const uint8_t **record,
                                        size_t *record_len);
/* LINE_UNHELD of `id` into `request`: 1 when written. */
int fzn_contact_devices_line_unheld(const uint8_t id[32], uint8_t *request, size_t cap, size_t *request_len);
/* A LINE_UNHELD, answered TAKEN with what `take` says of the id. 0 for anything else. */
size_t fzn_contact_devices_line_unheld_answer(const uint8_t *request, size_t request_len,
                                              int (*take)(void *ctx, const uint8_t id[32]), void *ctx, uint8_t *reply,
                                              size_t reply_cap);

/* ---- group lines told back, a line disowned, the alarm kept, sec 2062 ----------------------
 *
 * What a device taken out sealed into a group, as a member of it filed it, is told to its
 * person's hosts as LINE_TOLD tells a line between the two, through the group's own
 * conversation there; and the person may ask a contact who filed such a line to mark it as
 * not theirs (LINE_DISOWN). */

/* GROUP_LINE_TOLD, LINE_DISOWN and LINE_DISOWNED, `node/contact_devices_wire.situ`. */
#define FZN_CONTACT_DEVICES_GROUP_LINE_TOLD 79u
#define FZN_CONTACT_DEVICES_LINE_DISOWN 80u
#define FZN_CONTACT_DEVICES_LINE_DISOWNED 81u
#define FZN_CONTACT_DEVICES_GROUP_LINE_TOLD_MAX (2u + 32u + 32u + 16u + 8u + 2u + 512u)
#define FZN_CONTACT_DEVICES_LINE_DISOWN_LEN 50u
#define FZN_CONTACT_DEVICES_LINE_DISOWNED_LEN 19u
/* What became of a line a contact asked to be marked as not theirs. */
#define FZN_CONTACT_DISOWN_REFUSED 0u
#define FZN_CONTACT_DISOWN_MARKED 1u
#define FZN_CONTACT_DISOWN_ALREADY 2u
#define FZN_CONTACT_DISOWN_NONE 3u

/* WHICH HOST SEALED A GROUP'S LINE FILED HERE under `filed` (its filed id, sec 629) in
 * `group`, and the line's own id: kept in FZN_PERSIST_LINE_FROM under a hash of the two, so
 * once its person takes the host out the line can be told to them by the id they hold their
 * own under. 1 kept or found, 0 not. */
int fzn_contact_group_line_from_keep(const fzn_persist_ops_t *store, const fzn_hash_ops_t *hash, const uint8_t group[FZN_PUBKEY_LEN],
                                     const uint8_t filed[16], const uint8_t host[FZN_PUBKEY_LEN], const uint8_t id[16],
                                     uint64_t filed_ms);
int fzn_contact_group_line_from_get(const fzn_persist_ops_t *store, const fzn_hash_ops_t *hash, const uint8_t group[FZN_PUBKEY_LEN],
                                    const uint8_t filed[16], uint8_t host[FZN_PUBKEY_LEN], uint8_t id[16]);

/* HOW FAR A DEVICE'S LINES IN `group` WERE TOLD, as `fzn_contact_lines_told_*` for the
 * conversation between the two: a row per device and group. */
int fzn_contact_group_lines_told_get(const fzn_persist_ops_t *store, const fzn_hash_ops_t *hash, const uint8_t device[FZN_PUBKEY_LEN],
                                     const uint8_t group[FZN_PUBKEY_LEN], fzn_contact_lines_told_t *out);
int fzn_contact_group_lines_told_put(const fzn_persist_ops_t *store, const fzn_hash_ops_t *hash, const uint8_t device[FZN_PUBKEY_LEN],
                                     const uint8_t group[FZN_PUBKEY_LEN], const fzn_contact_lines_told_t *t);
int fzn_contact_group_lines_told_forget(const fzn_persist_ops_t *store, const fzn_hash_ops_t *hash,
                                        const uint8_t device[FZN_PUBKEY_LEN], const uint8_t group[FZN_PUBKEY_LEN]);

/* GROUP_LINE_TOLD into `request` (FZN_CONTACT_DEVICES_GROUP_LINE_TOLD_MAX): 1 when written. */
int fzn_contact_devices_group_line_told(const uint8_t device[FZN_PUBKEY_LEN], const uint8_t group[FZN_PUBKEY_LEN], const uint8_t id[16],
                                        uint64_t stime, const char *text, size_t len, uint8_t *request, size_t cap,
                                        size_t *request_len);
/* A GROUP_LINE_TOLD, answered LINE_TAKEN: `take` as a LINE_TOLD's, the group beside. */
size_t fzn_contact_devices_group_line_told_answer(const uint8_t *request, size_t request_len,
                                                  uint8_t (*take)(void *ctx, const uint8_t device[FZN_PUBKEY_LEN],
                                                                  const uint8_t group[FZN_PUBKEY_LEN], const uint8_t id[16],
                                                                  uint64_t stime, const char *text, size_t len),
                                                  void *ctx, uint8_t *reply, size_t reply_cap);

/* LINE_DISOWN into `request` (FZN_CONTACT_DEVICES_LINE_DISOWN_LEN): the line `id` in the two
 * users' own conversation (`group` NULL) or in `group`. 1 when written. */
int fzn_contact_devices_line_disown(const uint8_t *group, const uint8_t id[16], uint8_t *request, size_t cap, size_t *request_len);
/* A LINE_DISOWN, answered LINE_DISOWNED: `take` is handed the group (NULL for none) and the
 * id, and says what became of the line (FZN_CONTACT_DISOWN_*). 0 for anything else. */
size_t fzn_contact_devices_line_disown_answer(const uint8_t *request, size_t request_len,
                                              uint8_t (*take)(void *ctx, const uint8_t *group, const uint8_t id[16]), void *ctx,
                                              uint8_t *reply, size_t reply_cap);
/* LINE_DISOWNED read: the outcome for the line `id`, or -1 for anything else. */
int fzn_contact_devices_line_disowned_reply(const uint8_t *reply, size_t reply_len, const uint8_t id[16]);

/* THE LINES THIS USER ASKED `contact` TO MARK AS NOT THEIRS and that were not answered yet,
 * kept in FZN_PERSIST_LINE_FROM in pieces under a hash of the contact: each its group (all
 * zero for the two users' own conversation), its id, and when it was asked, in ms. */
typedef struct fzn_contact_disown {
	uint8_t group[FZN_PUBKEY_LEN];
	uint8_t id[16];
	uint64_t at;
} fzn_contact_disown_t;
/* KEPT, once: 1 kept now or before, 0 the store refused. `group` NULL for none. */
int fzn_contact_disown_add(const fzn_persist_ops_t *store, const fzn_hash_ops_t *hash, const uint8_t contact[FZN_PUBKEY_LEN],
                           const uint8_t *group, const uint8_t id[16], uint64_t at_ms);
/* THE ENTRY AT `at`, from 0: 1 with it, 0 past the last. */
int fzn_contact_disown_get(const fzn_persist_ops_t *store, const fzn_hash_ops_t *hash, const uint8_t contact[FZN_PUBKEY_LEN],
                           size_t at, fzn_contact_disown_t *out);
/* THE NEXT TO ASK OF ONE HOST IN ONE TALK, which asks `most` and has asked `sent`: `*at` is
 * FZN_CONTACT_DISOWN_START as the talk begins and is moved on by the caller past each one not let
 * go. `*place`, the caller's for that host, is where the next talk goes on, from the first again
 * after the last, sec 2440: every talk began at the first, and the first `most` refused kept the
 * others from ever being asked. 1 with `out`, 0 where this talk asks no more. */
#define FZN_CONTACT_DISOWN_START SIZE_MAX
int fzn_contact_disown_next(const fzn_persist_ops_t *store, const fzn_hash_ops_t *hash, const uint8_t contact[FZN_PUBKEY_LEN],
                            size_t *place, size_t *at, size_t sent, size_t most, fzn_contact_disown_t *out);
/* ANSWERED, and let go: the last entry moves into its place. 1 gone, or never kept. */
int fzn_contact_disown_drop(const fzn_persist_ops_t *store, const fzn_hash_ops_t *hash, const uint8_t contact[FZN_PUBKEY_LEN],
                            const uint8_t *group, const uint8_t id[16]);

/* THE CONVERSATIONS WHOSE CONTACTS TOLD THIS HOST OF LINES SENT IN THIS USER'S NAME from a
 * device taken out, the alarm's table: kept in one row, so the alarm stands its day across a
 * restart. `key` the contact, or the group where `group`; `at` 0 for an empty slot, which is
 * not kept. */
#define FZN_CONTACT_TOLD_ALARMS_MAX 8u
typedef struct fzn_contact_told_alarm {
	uint8_t key[FZN_PUBKEY_LEN];
	int group;
	size_t lines;
	uint64_t at;
} fzn_contact_told_alarm_t;
int fzn_contact_told_alarms_put(const fzn_persist_ops_t *store, const fzn_hash_ops_t *hash, const fzn_contact_told_alarm_t *a,
                                size_t n);
/* 1 with `*n` of them (none kept, 0), 0 for a row that will not read. */
int fzn_contact_told_alarms_get(const fzn_persist_ops_t *store, const fzn_hash_ops_t *hash, fzn_contact_told_alarm_t *out,
                                size_t cap, size_t *n);

#endif /* FZN_NODE_CONTACT_DEVICES_H */
