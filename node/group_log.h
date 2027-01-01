/*
 * A GROUP'S LOG, and the group it says, project.md sec 626: step 5a of sec
 * 608 on the holder's decisions of sec 625.
 *
 * WHAT A GROUP IS: its members (users, by root), its admins (members who
 * may change it), its settings, and the epoch -- a count every change of
 * membership moves, which step 5b turns into the key a line is sealed
 * under. All of it is derived, by `fzn_group_apply`, from the acts of
 * `node/group_act.h` in log order.
 *
 * WHO MAY DO WHAT, and why:
 *
 *   - ANY ADMIN adds or removes a member, and sets a setting. An admin is
 *     not removed as a member until removed as an admin, so a member
 *     removal cannot take the admin set by the side door.
 *   - A MEMBER LEAVES by an act of their own. The last admin may not:
 *     a group nobody may change is a group nobody can repair.
 *   - THE ADMIN SET CHANGES ONLY BY A MAJORITY of its admins (sec 625): an
 *     admin proposes adding or removing one, and other admins approve,
 *     until more than half have. One admin's stolen key can then disrupt
 *     membership, which the others can undo, but cannot take the group.
 *     A change of the admin set ends every open proposal, since the
 *     majority it counted toward is not the majority any more.
 *
 * THE LOG is kept in the store, each act under its group and place
 * (FZN_PERSIST_GROUP_ACT), and the group it derives beside it
 * (FZN_PERSIST_GROUP), so a group is read without a replay. Both core: a
 * log rolled back is a removed member readmitted.
 *
 * HOSTS AND EPOCHS, sec 627. A member's host names itself in the log (a
 * HOST act) -- or is named with the member, by the entry the adder kept for
 * it (sec 2040) -- and a member removed or left takes its hosts with it. Every
 * change of membership begins an epoch; the first KEYS act for it fixes
 * the commitment to its secret, and every KEYS act seals that secret to
 * listed hosts, each box to the prekey its HOST act carried. A later host
 * is given older epochs one at a time, newest first, and only while the
 * group backfills -- as far back as FZN_GROUP_EPOCHS_KEPT.
 *
 * A HOST WHOSE PREKEY ROTATED names itself again (sec 803): its entry then
 * points at the new act, whose prekey every later box is sealed to. The
 * act's `value` is 1 when the host still holds every epoch the log gave
 * it, and its marks stay; 0 when it may not -- a box sealed to the old
 * prekey after the rotation cannot be opened, the old secret being wiped
 * -- and its marks start again, so the current epoch and the older ones
 * are sealed to it anew. Only the host's own member may name it again.
 *
 * A HOST TAKEN OUT (HOST_OUT, sec 2052), by an admin or by its own member,
 * is unlisted and a new epoch begun; its key is kept among the group's outs,
 * so no HOST act of its own lists it again and an ADD naming it passes it
 * over. The same act with `value` 0 lets it back, and it names itself
 * again. A host taken out acts for nobody in that way: it may not take
 * another out or let one back.
 *
 * TWO ACTS AT ONE PLACE -- two admins acting at once on one head -- fork
 * the log. Every host keeps the one whose hash is lower, which needs no
 * coordination to agree on; the other's later acts go with it, and its
 * signer's host makes it again on the kept head when it learns of the
 * fork (sec 626 says where that stands).
 */
#ifndef FZN_NODE_GROUP_LOG_H
#define FZN_NODE_GROUP_LOG_H

#include <stddef.h>
#include <stdint.h>

#include "group_act.h"
#include "../persist/persist.h"

/* AS A ROW COUNTS THEM, in 16 bits, sec 930; smaller in a `small` build. */
#ifndef FZN_GROUP_MEMBERS_MAX
#define FZN_GROUP_MEMBERS_MAX 65535u
#endif
#define FZN_GROUP_ADMINS_MAX 16u
#define FZN_GROUP_PROPOSALS_MAX 8u
/* Members' hosts a group knows, sec 627. */
#ifndef FZN_GROUP_HOSTS_MAX
#define FZN_GROUP_HOSTS_MAX 65535u
#endif
/* Epochs whose commitment a group keeps, and so whose secret a later host
 * can still be given: the newest this many. */
#define FZN_GROUP_EPOCHS_KEPT 64u
#define FZN_GROUP_SECRET_LEN 32u
/* One host's share of a KEYS act: its key, and the secret sealed to its
 * prekey. */
#define FZN_GROUP_KEY_BOX_LEN (FZN_GROUP_SECRET_LEN + 50u)
#define FZN_GROUP_KEY_ENTRY_LEN (FZN_PUBKEY_LEN + FZN_GROUP_KEY_BOX_LEN)
#define FZN_GROUP_KEYS_PER_ACT 32u
/* GROUPS ONE HOST HOLDS, in a fixed table: a caller of
 * `fzn_group_log_list` that wants a bound. Every listing in fuzznet walks
 * them into a `fzn_group_held_t` instead, which grows (sec 773). */
#define FZN_GROUPS_HELD_MAX 256u

typedef enum fzn_group_log_err {
	FZN_GROUP_LOG_OK = 0,
	FZN_GROUP_LOG_ERR_MALFORMED = -1, /* a null, or a field out of range */
	FZN_GROUP_LOG_ERR_REFUSED = -2,   /* not an act, or its signature does not hold */
	FZN_GROUP_LOG_ERR_NOT_NEXT = -3,  /* it does not follow the log's head */
	FZN_GROUP_LOG_ERR_DENIED = -4,    /* its signer may not make it */
	FZN_GROUP_LOG_ERR_MOOT = -5,      /* it changes nothing: a member added twice */
	FZN_GROUP_LOG_ERR_FULL = -6,      /* past a bound above */
	FZN_GROUP_LOG_ERR_ABSENT = -7,    /* no such group, or no act there */
	FZN_GROUP_LOG_ERR_GAP = -8,       /* acts before it are missing here */
	FZN_GROUP_LOG_ERR_BACKEND = -9,   /* the store refused */
	FZN_GROUP_LOG_ERR_OUT = -10       /* its signer's person took that device out, sec 2051 */
} fzn_group_log_err_t;

const char *fzn_group_log_err_str(fzn_group_log_err_t err);

typedef struct fzn_group_proposal {
	uint8_t hash[32]; /* the proposing act's */
	uint8_t kind;     /* ADMIN_ADD or ADMIN_REMOVE */
	uint8_t subject[FZN_PUBKEY_LEN];
	uint8_t approvals[FZN_GROUP_ADMINS_MAX][FZN_PUBKEY_LEN];
	size_t n_approvals;
} fzn_group_proposal_t;

/* A MEMBER'S HOST, as its HOST act named it: whose it is, and which epochs
 * it was given. */
typedef struct fzn_group_host {
	uint8_t owner[FZN_PUBKEY_LEN];
	uint8_t key[FZN_PUBKEY_LEN];
	/* ITS HOST ACT'S PLACE, whose signer has its prekey -- or the ADD's that
	 * carried its entry, sec 2040: `fzn_group_log_host_device` reads either. */
	uint32_t seq;
	uint32_t joined_epoch; /* the epoch it joined in */
	uint32_t keyed_epoch;  /* the newest epoch sealed to it, 0 for none */
	/* THE OLDEST EPOCH IT HOLDS, from joined_epoch down: a backfill gives
	 * it the epoch before this, one at a time, newest first, so none is
	 * sealed to it twice. */
	uint32_t backfilled_to;
} fzn_group_host_t;

/* A HOST TAKEN OUT OF THE GROUP, sec 2052: whose it was, and its key, which
 * no act of its own lists again as that member's. */
typedef struct fzn_group_out {
	uint8_t owner[FZN_PUBKEY_LEN];
	uint8_t key[FZN_PUBKEY_LEN];
} fzn_group_out_t;

typedef struct fzn_group_commit {
	uint32_t epoch; /* 0 for an empty slot */
	uint8_t commit[32];
} fzn_group_commit_t;

/* WHAT A WHOLE LINE OF A GROUP'S LOG WEIGHS, sec 2230: how often a majority of the admins
 * took an admin out, and how often an admin took a member out. Neither ever falls as acts
 * are added. */
typedef struct fzn_group_weight {
	uint32_t admins_out;
	uint32_t members_out;
} fzn_group_weight_t;

typedef struct fzn_group {
	uint8_t id[FZN_GROUP_ID_LEN];
	uint32_t seq; /* acts applied: the next act's place */
	uint8_t head[32];
	uint32_t epoch;
	fzn_group_weight_t weight; /* its whole line's, sec 2230 */
	uint8_t backfill;
	/* THE NAME AN ADMIN GAVE IT, sec 2142; none, of length 0, until one does
	 * -- the maker's is in the CREATE act. */
	uint8_t name_len;
	char name[FZN_GROUP_NAME_MAX];
	uint8_t picture[FZN_GROUP_PICTURE_LEN]; /* its hash, sec 2265; zeros for none */
	uint8_t members[FZN_GROUP_MEMBERS_MAX][FZN_PUBKEY_LEN];
	size_t n_members;
	uint8_t admins[FZN_GROUP_ADMINS_MAX][FZN_PUBKEY_LEN];
	size_t n_admins;
	fzn_group_proposal_t proposals[FZN_GROUP_PROPOSALS_MAX];
	size_t n_proposals;
	fzn_group_host_t hosts[FZN_GROUP_HOSTS_MAX];
	size_t n_hosts;
	/* By epoch modulo FZN_GROUP_EPOCHS_KEPT. */
	fzn_group_commit_t commits[FZN_GROUP_EPOCHS_KEPT];
	/* THE HOSTS TAKEN OUT, sec 2052, last: copied and cleared as far as
	 * their count, as the two tables above are. */
	size_t n_outs;
	fzn_group_out_t outs[FZN_GROUP_HOSTS_MAX];
} fzn_group_t;

/* APPLY `a`, whose hash is `hash`, to `g`: the act already verified. A
 * CREATE starts `g` afresh; any other must follow `g`'s head. `g` is
 * unchanged on any error. Pure: the store is not read. */
fzn_group_log_err_t fzn_group_apply(fzn_group_t *g, const fzn_group_act_t *a,
                                    const uint8_t hash[32]);

/* `from` COPIED INTO `to`, its tables as far as their counts and no further: a
 * group is 7 MiB whole and a few kilobytes used, sec 2040. What lies past a
 * count in `to` is left as it was, and nothing reads it. */
void fzn_group_copy(fzn_group_t *to, const fzn_group_t *from);

/* WHICH OF TWO LINES OF ONE GROUP'S LOG WEIGHS MORE, sec 2230: above 0 for `a`, below 0 for
 * `b`, 0 where they weigh the same. The one with more admins taken out by a majority, then
 * the one with more members taken out by an admin. Counted over the whole of each: two
 * lines share all before the place they part, so it is their ends that are compared. Where
 * they weigh the same the lower hash at that place stands. A removal counts each time its
 * member was in; one signed by a device its own person's group acts took out does not. */
int fzn_group_outweighs(const fzn_group_weight_t *a, const fzn_group_weight_t *b);

int fzn_group_is_member(const fzn_group_t *g, const uint8_t root[FZN_PUBKEY_LEN]);
/* The host `key`, or NULL when the group does not list it. */
const fzn_group_host_t *fzn_group_host(const fzn_group_t *g, const uint8_t key[FZN_PUBKEY_LEN]);
/* The host `key` as one taken out of the group (sec 2052), or NULL when it
 * was not. */
const fzn_group_out_t *fzn_group_out(const fzn_group_t *g, const uint8_t key[FZN_PUBKEY_LEN]);
/* The host `key` as one taken out as `owner`'s, sec 2221, or NULL: the one
 * asked of an act it signs for `owner`. */
const fzn_group_out_t *fzn_group_out_of(const fzn_group_t *g, const uint8_t owner[FZN_PUBKEY_LEN],
                                        const uint8_t key[FZN_PUBKEY_LEN]);
/* Epoch `epoch`'s commitment, or NULL when it has none or is not kept. */
const uint8_t *fzn_group_commit(const fzn_group_t *g, uint32_t epoch);
/* THE NEXT EPOCH A BACKFILL GIVES `h`, sec 1523: the newest below the
 * oldest it holds that has a commitment -- an epoch never keyed has
 * nothing to give and is stepped over, and so is one no longer kept. 0
 * when none is left. */
uint32_t fzn_group_backfill_next(const fzn_group_t *g, const fzn_group_host_t *h);

/* WHAT AN EPOCH'S SECRET COMMITS TO: the hash of a label, the group, the
 * epoch and the secret, so a box opened to a secret that is not the
 * epoch's is told from one that is. */
int fzn_group_epoch_commit(const fzn_hash_ops_t *hash, const uint8_t id[FZN_GROUP_ID_LEN],
                           uint32_t epoch, const uint8_t secret[FZN_GROUP_SECRET_LEN],
                           uint8_t out[32]);
int fzn_group_is_admin(const fzn_group_t *g, const uint8_t root[FZN_PUBKEY_LEN]);

/* The tools the log needs: to hash and verify an act, and the member
 * capability a signer's proof is for. */
typedef struct fzn_group_log_ops {
	const fzn_persist_ops_t *store;
	const fzn_hash_ops_t *hash;
	const fzn_sign_ops_t *sign;
	const fzn_cap_id_t *member;
	/* EACH ACT A FORK DROPS, as its bytes, the one it lost to first: so a
	 * host can make its own again on the kept head (sec 626). NULL when
	 * nobody asks. Told before the log is written, so a stop between
	 * leaves an act kept to make again, never one lost. */
	void (*dropped)(void *ctx, const uint8_t *bytes, size_t len);
	void *dropped_ctx;
	/* THE SIGNER AS ITS PERSON'S, sec 2051. `device` judges the signer and an ADD's
	 * hosts -- by the person's trusted set where this host holds it -- in place of
	 * the first key's chain alone. `out` says whether the person's records took the
	 * signer's device out: 1 and `*since`, the time they did, or 0 where no time is
	 * known. Such a device's act is refused from where it was taken out on -- made
	 * then or later, or on an act that was -- and acts before stand: so a log a
	 * member joins later still reads. One taken out at no known time is refused
	 * wherever it is offered new, and judges no fork. NULL for either: the chain
	 * alone, and nobody out, as before. */
	fzn_group_device_judge_t device;
	int (*out)(void *ctx, const fzn_contact_device_t *d, uint64_t *since);
	void *judge_ctx;
} fzn_group_log_ops_t;

/* What an offered act did. */
typedef enum fzn_group_offer {
	FZN_GROUP_OFFER_TAKEN = 1,    /* applied at the head */
	FZN_GROUP_OFFER_HELD = 2,     /* this very act is already in the log */
	FZN_GROUP_OFFER_REPLACED = 3, /* it won a fork: the acts from its place on went */
	FZN_GROUP_OFFER_LOST = 4,     /* it lost a fork to the act already there */
	FZN_GROUP_OFFER_ASIDE = 5     /* of another line, kept in a tail until that is judged */
} fzn_group_offer_t;

/* THE END OF ANOTHER LINE OF A GROUP'S LOG, sec 2230, from the first act of it this host
 * does not hold: collected here, since what it weighs is known only once it is read, and
 * judged whole by `fzn_group_log_settle`. Zeroed to begin; one group's at a time; let go
 * by `fzn_group_tail_free`, which settling does too unless more of it may come. */
#define FZN_GROUP_TAIL_MAX ((size_t)8u << 20)
typedef struct fzn_group_tail {
	int on;          /* acts of a line are in it */
	int ended;       /* an act that may not stand, or its bound, was met: no more is taken */
	uint32_t from;   /* the place of its first act */
	uint32_t held;   /* how many are in it */
	uint64_t at;     /* when its last act says it was made */
	fzn_group_t *g;  /* the group as that line says it, id and head included */
	uint8_t *bytes;  /* the acts, each after its length in two octets */
	size_t len, cap;
} fzn_group_tail_t;

void fzn_group_tail_free(fzn_group_tail_t *tail);

/* TAKE an act's bytes: decoded, verified, and applied where it is the next of the log
 * held -- TAKEN -- or found there already, HELD. One that parts from the log held begins
 * `tail`, and the next of that line goes on it: ASIDE, the log untouched. NOT_NEXT,
 * DENIED and MOOT for an act that cannot stand where it says; GAP for one past the head
 * and the tail's, whose predecessors are to be fetched first; FULL past FZN_GROUP_TAIL_MAX. */
fzn_group_log_err_t fzn_group_log_take(const fzn_group_log_ops_t *ops, fzn_group_tail_t *tail,
                                       const uint8_t *bytes, size_t len, fzn_group_offer_t *did);

/* JUDGE `tail` against the log held: REPLACED where its line stands, and the log is that line
 * from here on, or TAKEN where the log held was that line's beginning; HELD where all of it
 * is held by now; LOST where the log held stands. `whole`: no more of that line will come.
 * Without it one that does not stand as far as it is read is ASIDE, and kept: a line only
 * ever gains by what follows, so one that stands is taken at once. `*from` the first place
 * that changed, `*dropped` how many acts went, each told to `ops->dropped`. */
fzn_group_log_err_t fzn_group_log_settle(const fzn_group_log_ops_t *ops, fzn_group_tail_t *tail, int whole,
                                         fzn_group_offer_t *did, uint32_t *from, size_t *dropped);

/* OFFER one act's bytes to the log, a line that ends with it: taken and settled in one. On
 * REPLACED `*dropped` counts the acts that went. */
fzn_group_log_err_t fzn_group_log_offer(const fzn_group_log_ops_t *ops, const uint8_t *bytes,
                                        size_t len, fzn_group_offer_t *did, size_t *dropped);

/* ---- another host's line, asked for and answered, sec 2230 ---------------- */

/* A PLACE OF A LINE: after how many acts, and the last of them's hash. */
typedef struct fzn_group_log_place {
	uint32_t place;
	uint8_t hash[32];
} fzn_group_log_place_t;

#define FZN_GROUP_LOG_PLACES_MAX 24u
#define FZN_GROUP_LOG_ACTS_MAX 1024u
#define FZN_GROUP_LOG_ASK_MAX (3u + FZN_GROUP_ID_LEN + 9u + FZN_GROUP_LOG_PLACES_MAX * 36u)
#define FZN_GROUP_LOG_PART_HEAD (3u + FZN_GROUP_ID_LEN + 4u + 32u + 8u + 2u)

/* `node/group_act_record.situ`'s `fzn_group_log_ask` and `fzn_group_log_part`, as read. */
typedef struct fzn_group_log_ask {
	uint8_t group[FZN_GROUP_ID_LEN];
	fzn_group_weight_t weight;
	size_t n;
	fzn_group_log_place_t places[FZN_GROUP_LOG_PLACES_MAX];
} fzn_group_log_ask_t;

typedef struct fzn_group_log_part {
	uint8_t group[FZN_GROUP_ID_LEN];
	uint32_t seq;
	uint8_t head[32];
	fzn_group_weight_t weight;
	size_t n;            /* how many acts it carries */
	const uint8_t *acts; /* each after its length in two octets, in the message */
	size_t acts_len;
} fzn_group_log_part_t;

size_t fzn_group_log_ask_write(const fzn_group_log_ask_t *ask, uint8_t *out, size_t cap);
int fzn_group_log_ask_read(const uint8_t *bytes, size_t len, fzn_group_log_ask_t *out);
size_t fzn_group_log_part_write(const fzn_group_log_part_t *part, uint8_t *out, size_t cap);
int fzn_group_log_part_read(const uint8_t *bytes, size_t len, fzn_group_log_part_t *out);

/* THE PLACE after the first `place` acts of the log held of group `id`; 0 when not held. */
int fzn_group_log_place_of(const fzn_group_log_ops_t *ops, const uint8_t id[FZN_GROUP_ID_LEN], uint32_t place,
                           fzn_group_log_place_t *out);
/* PLACES OF `g`'S LOG for an ask: its head, and further back by twice as much each time. */
size_t fzn_group_log_places(const fzn_group_log_ops_t *ops, const fzn_group_t *g,
                            fzn_group_log_place_t places[FZN_GROUP_LOG_PLACES_MAX]);

/* WHAT A DEVICE ITS PERSON TOOK OUT DID PAST ITS CUT, TAKEN BEFORE THIS HOST HEARD, sec
 * 2051: the acts of group `id` from place `floor` (1 at least) to the head judged by
 * `ops->out` as one held is, and the log cut back to the first found -- it and every act
 * after it gone, each reported to `ops->dropped` as a fork's are, so this host makes its
 * own again on the head kept. `*cut` how many went, 0 for none; `*judged` the head's place
 * the judging reached, the next call's `floor`. */
fzn_group_log_err_t fzn_group_log_cut_out(const fzn_group_log_ops_t *ops, const uint8_t id[FZN_GROUP_ID_LEN],
                                          uint32_t floor, size_t *cut, uint32_t *judged);

fzn_group_log_err_t fzn_group_log_get(const fzn_persist_ops_t *store,
                                      const uint8_t id[FZN_GROUP_ID_LEN], fzn_group_t *out);

/* What reading a group anew did, sec 2076. */
typedef enum fzn_group_reread {
	FZN_GROUP_REREAD_NONE = 0, /* kept by this build already: nothing read */
	FZN_GROUP_REREAD_READ = 1, /* every act read again, the group kept as they say */
	FZN_GROUP_REREAD_CUT = 2,  /* an act these rules refuse: the log cut back before it */
	FZN_GROUP_REREAD_KEPT = 3  /* an act not held or not read: kept as it was */
} fzn_group_reread_t;

/* WHETHER `h` IS LISTED BY AN ACT IT SIGNED -- the group's making, or its own
 * naming -- and not by the ADD that brought its member in, which says it on the
 * adder's word (sec 2221). 0 where the act is not read. */
int fzn_group_log_host_by_itself(const fzn_group_log_ops_t *ops, const fzn_group_t *g, const fzn_group_host_t *h);

/* A GROUP KEPT BY AN EARLIER BUILD, READ ANEW FROM ITS ACTS, sec 2076: once,
 * where the store holds it at a version before this build's. A build before
 * sec 2040 took an ADD naming the member's hosts without listing them, and a
 * group is never derived from its acts again but where a fork is judged, so
 * every KEYS act sealed to such a host was refused there for good, after an
 * update too. `was` gets the group as kept and `now` as its acts say, each
 * the caller's room. `*did` says what came of it; `*at` the place the reading
 * reached; `*cut` how many acts went on CUT, each reported to `ops->dropped`
 * as a fork's are. Kept at this build's version whatever came of it, so it
 * is read once. */
fzn_group_log_err_t fzn_group_log_reread(const fzn_group_log_ops_t *ops, const uint8_t id[FZN_GROUP_ID_LEN],
                                         fzn_group_t *was, fzn_group_t *now, fzn_group_reread_t *did,
                                         uint32_t *at, size_t *cut);

/* The act at place `seq` of group `id`, as its bytes. */
fzn_group_log_err_t fzn_group_log_act(const fzn_group_log_ops_t *ops,
                                      const uint8_t id[FZN_GROUP_ID_LEN], uint32_t seq,
                                      uint8_t *out, size_t cap, size_t *len);

/* HOST `h`'s ENTRY AS THE LOG NAMED IT, its prekey the one a box is sealed to:
 * its own HOST act's signer, the creator's, or the entry an ADD carried for it
 * (sec 2040). ABSENT when the act at its place names no such host. */
fzn_group_log_err_t fzn_group_log_host_device(const fzn_group_log_ops_t *ops, const fzn_group_t *g,
                                              const fzn_group_host_t *h, fzn_contact_device_t *out);

/* FILE `g` AS ITS LOG'S DERIVED GROUP, without the acts: what the log does
 * after each act, given to a test or a tool that builds a group by
 * `fzn_group_apply`. A group put this way has no acts to serve, so no other
 * host can learn it from this one. */
fzn_group_log_err_t fzn_group_log_put(const fzn_persist_ops_t *store, const fzn_group_t *g);

/* Every group held, by id, `cap` of them: more than `cap` fails whole. */
fzn_group_log_err_t fzn_group_log_list(const fzn_persist_ops_t *store,
                                       uint8_t (*ids)[FZN_GROUP_ID_LEN], size_t cap,
                                       size_t *count);

/* ROOM FOR EVERY GROUP HELD, grown as a walk needs it, sec 773: a host
 * held FZN_GROUPS_HELD_MAX in every listing, and past it each failed whole
 * -- a stream granted to a group read as granted to nobody, and the
 * groups round asked for none of them. Zeroed to begin, kept to be filled
 * again (its room is reused), freed by `fzn_group_held_free`. */
typedef struct fzn_group_held {
	uint8_t (*ids)[FZN_GROUP_ID_LEN];
	size_t n, cap;
} fzn_group_held_t;

/* EVERY SUBJECT OF `slot`, walked into `held`: FZN_PERSIST_GROUP for every
 * group held, as `fzn_group_log_held` asks; a group's own slot, such as
 * its label, for the groups this host names. BACKEND when the store
 * cannot walk or there is no memory, `held` then as far as it got. */
fzn_group_log_err_t fzn_group_log_held_in(const fzn_persist_ops_t *store, fzn_persist_slot_t slot,
                                          fzn_group_held_t *held);
fzn_group_log_err_t fzn_group_log_held(const fzn_persist_ops_t *store, fzn_group_held_t *held);
void fzn_group_held_free(fzn_group_held_t *held);

#endif /* FZN_NODE_GROUP_LOG_H */
