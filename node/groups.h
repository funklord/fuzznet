/*
 * GROUPS AS A HOST USES THEM, project.md sec 626: this host's names for the
 * groups it holds, the acts it makes on its user's behalf, the verbs, and
 * the membership a grant to a group reads. The log is `node/group_log.h`.
 *
 * A NAME IS THIS HOST'S, never the log's (sec 516): `add group NAME` makes
 * a group and names it here; a group learned from another member's host is
 * named here by the first 8 bytes of its id in hex until somebody renames
 * it. A grant names a group as `@NAME`, which no contact name can be.
 *
 * A MEMBER IS A USER, by root, so a member is added by contact name -- a
 * contact's key is its user's root (sec 614). The verbs, all this node's
 * own user's:
 *
 *     add group NAME                   a group made, this user its admin: ok ID
 *     remove group NAME                left; its name and shares forgotten
 *     add member GROUP CONTACT         an admin's
 *     remove member GROUP WHO          an admin's
 *     add admin GROUP WHO              a proposal, or an approval of one
 *     remove admin GROUP WHO           the same
 *     set group GROUP backfill 0|1     an admin's
 *     set group GROUP name NAME        an admin's: its name for every member, sec 2142
 *     list group [FROM]                ok TOTAL FROM NAME,COUNT,ID,ADMIN,LINES ..., those this
 *                                      user is in; ID the group's, 64 hex (sec 647); ADMIN 1
 *                                      where this user may change it (sec 927); LINES how many
 *                                      are held here, so a client skips a group not moved
 *                                      (sec 929)
 *     get group NAME                   ok COUNT MEMBER ..., an admin as *NAME; stops where
 *                                      the reply fills, COUNT still all of them
 *     get group NAME member [FROM]     ok TOTAL FROM MEMBER ..., paged (sec 927)
 *     get group NAME id                ok ID, the group's, 64 hex: a group this user
 *                                      was taken out of keeps its name here, and no
 *                                      list names its id any more (sec 2046)
 *     get group NAME water [FROM]      ok TOTAL FROM MINE MEMBER,HOST,HAVE,AT ...:
 *                                      MINE the last place in this host's stream
 *                                      there, and for each other host the place
 *                                      it last said it holds up to, and when that
 *                                      changed, ms, `-,-` for one that has said
 *                                      nothing here (sec 911)
 *     get epoch GROUP                  ok EPOCH held|none, this host's secret
 *
 * WHO is a contact's name, or a member's root as 64 hex -- the key `get
 * group` lists a member who is no contact by (sec 1985). Adding takes a
 * contact.
 *
 * GROUP, and NAME where a group is found, is this host's name for it or
 * its id as 64 hex, as `list group` prints it (sec 647); so is `@GROUP`
 * wherever a grant, a share or a line names a group.
 */
#ifndef FZN_NODE_GROUPS_H
#define FZN_NODE_GROUPS_H

#include <stddef.h>
#include <stdint.h>

#include "group_lines.h"
#include "group_log.h"
#include "../log/entry.h"
#include "../contact/contact.h"
#include "../local/vocabulary.h"
#include "../session/aead.h"
#include "../session/agree.h"
#include "../session/random.h"

/* ---- names ---------------------------------------------------------------- */

/* The group this host names `name`, or whose id `name` is as 64 hex (sec
 * 647) -- among the groups this host names either way. NAME when it is
 * neither a contact name nor an id; ABSENT when no group is found. */
fzn_contact_err_t fzn_node_group_find(const fzn_persist_ops_t *store, const char *name,
                                      size_t len, uint8_t id[FZN_GROUP_ID_LEN]);

/* This host's name for `id`, NUL ended in `name`. ABSENT when unnamed. */
fzn_contact_err_t fzn_node_group_name(const fzn_persist_ops_t *store,
                                      const uint8_t id[FZN_GROUP_ID_LEN],
                                      char name[FZN_CONTACT_NAME_MAX + 1u], size_t *len);

/* NAME `id` so here. TAKEN when another group has the name. */
fzn_contact_err_t fzn_node_group_rename(const fzn_persist_ops_t *store,
                                        const uint8_t id[FZN_GROUP_ID_LEN], const char *name,
                                        size_t len);

/* ---- membership ----------------------------------------------------------- */

/* THE GROUPS `root` IS A MEMBER OF, among those held, into `out`, grown to
 * hold them (sec 773): what a grant to a group is read through, at the
 * request. */
/* WHEN `member` JOINED group `id`, sec 804, as a floor in milliseconds: the end
 * of the second of its last ADD act, or of the CREATE act for the user who made
 * it (`fzn_node_group_floor_ms`). A MEMBER WHOSE JOINING THIS HOST CANNOT SEE --
 * no such act read -- is UINT64_MAX, withheld everything: taken as there from
 * the start it was handed the history a share kept from later members, the one
 * error sec 22 cannot undo. */
uint64_t fzn_node_group_floor_ms(uint64_t joined_at_s);
uint64_t fzn_node_group_joined_ms(const fzn_persist_ops_t *store, const fzn_hash_ops_t *hash,
                                  const uint8_t id[FZN_GROUP_ID_LEN], const fzn_group_t *g,
                                  const uint8_t *member);

fzn_contact_err_t fzn_node_group_ids_of(const fzn_persist_ops_t *store,
                                        const uint8_t root[FZN_PUBKEY_LEN],
                                        fzn_group_held_t *out);

/* THE SAME, OF THOSE `self` IS IN TOO: what this user shared with a group is for its members
 * while this user is one. A group's log is held on after they left it or were taken out, and
 * by it alone its members went on being given where they are and what they wrote since.
 * sec 2286. `self` NULL is of every one held. */
fzn_contact_err_t fzn_node_group_ids_shared(const fzn_persist_ops_t *store, const uint8_t *self,
                                            const uint8_t root[FZN_PUBKEY_LEN], fzn_group_held_t *out);

/* WHOSE HOST `host` IS, as a group knows: a host some group held here lists
 * for a member, in a group `self` -- this user's root -- is a member of
 * too. Its member's root into `owner`; 0 when no such group holds it.
 * sec 630: what lets a member's host be served as its member. */
int fzn_node_group_host_owner(const fzn_persist_ops_t *store, const uint8_t self[FZN_PUBKEY_LEN],
                              const uint8_t host[FZN_PUBKEY_LEN], uint8_t owner[FZN_PUBKEY_LEN]);

/* ---- acting --------------------------------------------------------------- */

typedef struct fzn_node_groups {
	fzn_group_log_ops_t log;
	/* SIGNS AS THIS HOST, whose proof `signer` gives: the user's root,
	 * this host's record and the root's chain to it. 0 when it has none,
	 * and then no act can be made. */
	const fzn_sign_ops_t *host_sign;
	int (*signer)(void *ctx, fzn_contact_device_t *out);
	void *signer_ctx;
	const fzn_random_ops_t *rng;
	uint64_t (*clock)(void); /* seconds */
	/* A GROUP'S SHARES FORGOTTEN, when it is forgotten here (sec 478):
	 * 0 when they would not all go, and the group then stays. */
	int (*forget)(void *ctx, const uint8_t id[FZN_GROUP_ID_LEN]);
	void *forget_ctx;
	/* AN ACT MADE HERE, for the daemon to carry to the members' hosts. */
	void (*acted)(void *ctx, const uint8_t id[FZN_GROUP_ID_LEN]);
	void *acted_ctx;
	/* SEALING AND OPENING EPOCH SECRETS, sec 627: this host's prekey
	 * secret opens a box sealed to it. NULL agree: this host keeps none. */
	const fzn_agree_ops_t *agree;
	const fzn_aead_ops_t *aead;
	const fzn_agree_secret_t *agree_secret;
	/* THE LINES HELD HERE, sec 911, for what members say they hold. NULL:
	 * this host keeps none. */
	const fzn_group_lines_t *lines;
	/* WHETHER LISTED HOST `h` OF `g` IS TAKEN OUT BY ITS OWN PERSON, as this
	 * host judges it, sec 2052: its owner's estate took it back. Such a host
	 * is sealed no epoch's secret here until the log takes it out -- the
	 * sealer's own choice, needing no admin. NULL: none is. */
	int (*host_out)(void *ctx, const fzn_group_t *g, const fzn_group_host_t *h);
	void *host_out_ctx;
	/* WHETHER HOST `key` MAY BE THERE, sec 2213: `own`, of this host's own estate, where it was heard
	 * lately; another person's unless it was heard once and is no more. One that is not is waited
	 * for by nobody. NULL: each is. */
	int (*host_here)(const uint8_t key[FZN_PUBKEY_LEN], int own);
	/* WHAT A TEND DECIDED THAT A PERSON MAY ASK ABOUT, a line each, sec 2221. NULL: unsaid. */
	void (*said)(void *ctx, fzn_entry_level_t level, const char *line);
	void *said_ctx;
} fzn_node_groups_t;

/* HOW LONG HOST `self` LEAVES AN EPOCH of `held` to those before it, seconds, sec 2213, once it is
 * owed: by its owner's place among the members, and its own among its owner's hosts that were heard
 * lately, so that no two hosts, of one person's or of two, come to it together. */
uint64_t fzn_node_groups_duty_wait(const fzn_node_groups_t *g, const fzn_group_t *held, const uint8_t self[FZN_PUBKEY_LEN]);

/* MAKE AN ACT on `id`'s head -- or with `id` NULL a new group, its id into
 * `made` -- signed as this host, and offered to the log. */
fzn_group_log_err_t fzn_node_groups_act(const fzn_node_groups_t *g, uint8_t kind,
                                        const uint8_t *id, const uint8_t subject[FZN_PUBKEY_LEN],
                                        uint8_t setting, uint64_t value,
                                        uint8_t made[FZN_GROUP_ID_LEN]);

/* `owner` ADDED to `id` with the hosts of theirs given, and those this host knows, sec 2270: for
 * one who asked by a code, and is no contact here. */
fzn_group_log_err_t fzn_node_groups_add(const fzn_node_groups_t *g, const uint8_t id[FZN_GROUP_ID_LEN],
                                        const uint8_t owner[FZN_PUBKEY_LEN], const fzn_contact_device_t *given, size_t n);

/* WHETHER `owner`, no member of `held` now, was last taken out of it by an admin, rather than
 * gone by their own word or never in it. */
int fzn_node_groups_taken_out(const fzn_node_groups_t *g, const uint8_t id[FZN_GROUP_ID_LEN], const fzn_group_t *held,
                              const uint8_t owner[FZN_PUBKEY_LEN]);
/* HOW `owner` WENT, the newest act that ended their membership: FZN_GROUP_ACT_LEAVE,
 * FZN_GROUP_ACT_REMOVE, or 0 for none; `*at` when by its maker's clock, and `*leaves` how
 * often they have left by their own word (either may be NULL), sec 2275. */
uint8_t fzn_node_groups_went(const fzn_node_groups_t *g, const uint8_t id[FZN_GROUP_ID_LEN], const fzn_group_t *held,
                             const uint8_t owner[FZN_PUBKEY_LEN], uint64_t *at, uint32_t *leaves);
/* HOW MANY TIMES somebody was taken out of the group as `held` has its log. */
uint32_t fzn_node_groups_removals(const fzn_node_groups_t *g, const uint8_t id[FZN_GROUP_ID_LEN], const fzn_group_t *held);

/* THIS HOST'S OWN ACTS A FORK DROPPED, sec 626, kept until the sync that
 * dropped them is done: the log is not offered into from inside an offer.
 * As many as were dropped, sec 947: each is something the user did.
 *
 * AND ON DISK, sec 951, as the log handed each over, in
 * FZN_PERSIST_GROUP_LOST under its hash: the making again waits for a
 * round's end, and a host stopped before it lost the act. */
typedef struct {
	struct fzn_node_groups_lost_act {
		uint8_t kind, setting;
		uint8_t group[FZN_GROUP_ID_LEN];
		uint8_t subject[FZN_PUBKEY_LEN];
		uint64_t value, at;
		uint8_t held[FZN_PUBKEY_LEN]; /* its key on disk */
		/* WHAT IT CARRIES, its own room: a SET's name or picture, and since sec 2275 the
		 * hosts an ADD names, which for somebody who is nobody's contact stand nowhere else. */
		uint8_t *payload;
		size_t payload_len;
	} *acts;
	size_t n, cap;
} fzn_node_groups_lost_t;

/* ---- another host's line read to its end, sec 2230 ------------------------ */

/* HOW MANY ASKS one line is read in at the most: its bound in bytes, FZN_GROUP_TAIL_MAX,
 * is met before it where each answer is full. */
#define FZN_NODE_GROUPS_READ_ASKS 256u

typedef enum fzn_node_groups_read_end {
	FZN_NODE_GROUPS_READ_ON = 0,       /* more is asked */
	FZN_NODE_GROUPS_READ_SAME = 1,     /* the two hold one line, or theirs is taken */
	FZN_NODE_GROUPS_READ_LOST = 2,     /* this host's stands, and theirs says it weighs no more */
	FZN_NODE_GROUPS_READ_UNPROVED = 3, /* theirs was said to weigh more than this host's, and does not */
	FZN_NODE_GROUPS_READ_MOVED = 4,    /* they went to another line meanwhile: read again another time */
	FZN_NODE_GROUPS_READ_SILENT = 5    /* no answer, or none that reads: a build from before sec 2230 */
} fzn_node_groups_read_end_t;

/* ONE GROUP'S LINE AS ANOTHER HOST HOLDS IT, being read. `take` is handed each act that
 * comes, `judge` the tail when some more of it is read, both as `fzn_group_log_take` and
 * `fzn_group_log_settle` say -- so the caller tells what they did. Zeroed to begin, with
 * those two set. */
typedef struct fzn_node_groups_reading {
	fzn_group_log_err_t (*take)(void *ctx, const uint8_t *bytes, size_t len, fzn_group_tail_t *tail);
	fzn_group_offer_t (*judge)(void *ctx, fzn_group_tail_t *tail, int whole);
	void *ctx;
	uint8_t group[FZN_GROUP_ID_LEN];
	fzn_group_tail_t tail;
	uint32_t reached; /* the place read to, of the log held */
	size_t asks;
	int claimed;      /* theirs was said to weigh more */
	fzn_node_groups_read_end_t end;
} fzn_node_groups_reading_t;

/* THE FIRST ASK for group `id`, into `request`: its length, 0 where the group is not held. */
size_t fzn_node_groups_read_begin(const fzn_node_groups_t *g, fzn_node_groups_reading_t *r,
                                  const uint8_t id[FZN_GROUP_ID_LEN], uint8_t *request, size_t cap);
/* AN ANSWER, or NULL for none: 1 and the next ask, or 0 when it is over, `r->end` saying how. */
int fzn_node_groups_read_step(const fzn_node_groups_t *g, fzn_node_groups_reading_t *r, const uint8_t *reply,
                              size_t reply_len, uint8_t *request, size_t cap, size_t *request_len);
/* LET GO of, wherever it was. */
void fzn_node_groups_read_free(fzn_node_groups_reading_t *r);

/* AN ASK ANSWERED from the log held, told no act at or past `until` where that is not 0: the
 * acts past the highest place in common, or none where the asker's line weighs more, and
 * `*behind` is then set. The answer's length, 0 for an ask that does not read, or of a group
 * not held. Whether the asker may be told is the caller's to have judged. */
size_t fzn_node_groups_read_answer(const fzn_node_groups_t *g, const fzn_group_log_ask_t *ask, uint32_t until,
                                   uint8_t *reply, size_t cap, int *behind);

/* A DROPPED ACT, as the log's `dropped` hands it: kept if it is this host's,
 * in memory and on disk. 0 when it is and memory ran out, and it will not be
 * made again; one not written to disk is made again unless the host stops. */
int fzn_node_groups_lost_keep(const fzn_node_groups_t *g, fzn_node_groups_lost_t *lost,
                              const uint8_t *bytes, size_t len);

/* EACH MADE AGAIN on the kept head, where it still means something -- one
 * made moot or no longer allowed by the act it lost to is let go -- and
 * `lost` left empty. How many were made; `*tried` how many were kept.
 *
 * AT THE TIME IT WAS MADE, sec 946. The user acted then: a member's floor is
 * its ADD act's time, so an ADD stamped now would withhold from that member
 * what was written in between. */
size_t fzn_node_groups_lost_redo(const fzn_node_groups_t *g, fzn_node_groups_lost_t *lost,
                                 size_t *tried);

/* AT A START: the acts kept on disk and not yet made again, into `lost`, to
 * be made at the next `fzn_node_groups_lost_redo`. How many; -1 when the
 * store could not be listed, or memory ran out. */
long fzn_node_groups_lost_load(const fzn_node_groups_t *g, fzn_node_groups_lost_t *lost);
/* WHAT MEMORY HAS OF THEM let go; what is on disk stays. */
void fzn_node_groups_lost_free(fzn_node_groups_lost_t *lost);

/* A GROUP LEARNED FROM ANOTHER HOST, named here if it is not yet, sec 837:
 * by the name its maker gave it, carried in its CREATE act, where that
 * name is free here -- and otherwise, or for a group made before the name
 * was carried, by its id's first 8 bytes in hex, as before. ONE AN ADMIN HAS
 * NAMED SINCE (sec 2142) goes by that name instead, one named here already
 * too. OK when it is named.
 *
 * ONE THIS USER LEFT on another device loses its name here too, and what this host
 * shared with it, as it did there: ABSENT. */
fzn_contact_err_t fzn_node_groups_name_learned(const fzn_node_groups_t *g,
                                               const uint8_t id[FZN_GROUP_ID_LEN]);

/* GROUP `id`'S PICTURE IS THE ONE OF `hash`, zeros for none, sec 2265: an admin's act,
 * MOOT where it is that one. The bytes are the caller's to keep and to give. */
fzn_group_log_err_t fzn_node_groups_picture(const fzn_node_groups_t *g, const uint8_t id[FZN_GROUP_ID_LEN],
                                            const uint8_t hash[FZN_GROUP_PICTURE_LEN]);

/* ---- epochs, sec 627 ----------------------------------------------------- */

/* EPOCH `epoch` OF GROUP `id`'s SECRET, as this host holds it: ABSENT when
 * it was never opened here. Kept in FZN_PERSIST_GROUP_EPOCH, core. */
fzn_group_log_err_t fzn_node_groups_secret(const fzn_node_groups_t *g,
                                           const uint8_t id[FZN_GROUP_ID_LEN], uint32_t epoch,
                                           uint8_t out[FZN_GROUP_SECRET_LEN]);

/* THE EPOCH A LINE WRITTEN AT `ms` BELONGS TO, sec 905, as `self`, a host of the group's,
 * seals it. Lines are sealed at the next round, and sealed under the epoch of that moment one
 * written before a member joined reached it, with the group's backfill off. So a group that
 * does not backfill goes back past each member added since the line, to the end of the second,
 * as a joining's floor does (sec 656). A removal stops the walk: what was written before it is
 * sealed where the removed cannot read. NO FURTHER BACK THAN THIS HOST'S OWN JOINING where the
 * secret is not held, sec 2420: that one is never given to it. */
uint32_t fzn_node_groups_epoch_at(const fzn_node_groups_t *g, const fzn_group_t *held, const uint8_t self[FZN_PUBKEY_LEN],
                                  uint64_t ms);

/* THE SAME, AND THE ONE GROUP `held` COMMITTED TO for that epoch, sec 1519:
 * a secret this host drew on the side of a fork that lost is not the
 * epoch's, so it is forgotten here and ABSENT is returned -- the duties
 * then take the right one from its box. Lines are sealed and opened only
 * under this: the raw read opened the group's lines with the lost side's
 * secret, failed, and retried in silence (fuzzypickles' inbox
 * 20261127T1213Z). MOOT when the epoch has no commitment held. */
fzn_group_log_err_t fzn_node_groups_secret_committed(const fzn_node_groups_t *g, const fzn_group_t *held,
                                                     uint32_t epoch, uint8_t out[FZN_GROUP_SECRET_LEN]);

/* THE SECRETS A LOST FORK LEFT HERE, sec 1520: one this host drew for an
 * epoch whose commitment another host's act fixed, kept when the
 * committed lookup forgets it -- so the lines this host sealed under it
 * before the fork was seen can be opened here and sealed again under the
 * committed one; nobody else holds it, so those lines open for nobody
 * else. Up to `cap` into `epochs` and `secrets`, `*n` set; ABSENT when the
 * group has none. */
fzn_group_log_err_t fzn_node_groups_forked_secrets(const fzn_node_groups_t *g,
                                                   const uint8_t id[FZN_GROUP_ID_LEN], uint32_t *epochs,
                                                   uint8_t (*secrets)[FZN_GROUP_SECRET_LEN], size_t cap,
                                                   size_t *n);
/* `secret`, lost of epoch `epoch`, let go: its lines are sealed again. */
fzn_group_log_err_t fzn_node_groups_forked_forget(const fzn_node_groups_t *g, const uint8_t id[FZN_GROUP_ID_LEN],
                                                  uint32_t epoch, const uint8_t secret[FZN_GROUP_SECRET_LEN]);

/* THIS HOST'S DUTIES TO GROUP `id`, each act made counted into `*made`:
 *
 *   - a member's host not yet among the group's hosts names itself (HOST);
 *   - a secret sealed to it and not yet opened here is opened and kept;
 *   - the current epoch with no secret yet gets one, drawn here (KEYS);
 *   - a host not given the current epoch is sealed it, by a host that
 *     holds it (KEYS);
 *   - while the group backfills, a host is given the epoch before the
 *     oldest it holds, as far back as the group keeps (KEYS).
 *
 * Anything this host cannot do -- it holds no secret, it is not a member
 * -- is left to a host that can. */
fzn_group_log_err_t fzn_node_groups_tend(const fzn_node_groups_t *g,
                                         const uint8_t id[FZN_GROUP_ID_LEN], size_t *made);

/* THE VERBS above: 0 when the request is none of them. */
size_t fzn_node_groups_local(const fzn_node_groups_t *g, const fzn_request_t *request,
                             char *reply, size_t cap);

/* EVERY GROUP THIS USER IS IN, as `list group` lists them, sec 1170: ID its
 * id; NAME this host's for it, or its id's first eight bytes in hex;
 * MEMBERS how many; ADMIN 1 when this user may change it (sec 927); LINES
 * how many of its lines are held. ID is good only during the call. 1 once
 * each was handed over, 0 when the groups did not read. */
typedef struct fzn_node_group_row {
	const uint8_t *id;
	char name[FZN_CONTACT_NAME_MAX + 1u];
	size_t name_len;
	size_t members;
	int admin;
	uint64_t lines;
} fzn_node_group_row_t;
int fzn_node_groups_each(const fzn_node_groups_t *g, void (*each)(void *ctx, const fzn_node_group_row_t *row),
                         void *ctx);

/* ONE GROUP'S ROSTER, as `get group NAME member` lists it, sec 1179: each
 * member's root KEY, whether the roster marks it an ADMIN, and NAME this
 * user's contact name for it, empty for a member who is no contact here.
 * KEY is good only during the call. 1 once each was handed over, 0 when the
 * group did not read -- no group by that id among them. */
typedef struct fzn_node_group_member {
	const uint8_t *key;
	int admin;
	char name[FZN_CONTACT_NAME_MAX + 1u];
	size_t name_len;
} fzn_node_group_member_t;
int fzn_node_groups_members_each(const fzn_node_groups_t *g, const uint8_t id[FZN_GROUP_ID_LEN],
                                 void (*each)(void *ctx, const fzn_node_group_member_t *member),
                                 void *ctx);

#endif /* FZN_NODE_GROUPS_H */
