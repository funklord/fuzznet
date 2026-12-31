/* The estate's configuration on a node: settings kept at their rank, the one
 * in force read, a node's own written into the journal, and the verbs.
 * project.md sec 540, stage 2 of sec 535; `state/setting.h` is the object.
 *
 * EVERY NODE HOLDS EVERY CELL. A setting is an act in its setter's estate
 * stream (stream 1), so every member that follows the estate applies it, and
 * every admin node is a source and a backup of every other's configuration,
 * a host's own local configuration among it -- the holder's of 2026-10-08.
 *
 * ONE ROW PER (CELL, RANK) in persist slot FZN_PERSIST_SETTING, the setting
 * that stands at that rank as its setter signed it. The value IN FORCE is the
 * highest rank whose standing setting sets one; a clear at a rank withdraws
 * that rank's layer and no more.
 *
 * A RANK IS JUDGED, never claimed: `fzn_node_apply_rank` decides it from the
 * setter's standing -- a root, an admin by a chain that verifies, or the host
 * writing its own host-scoped cell by its member chain -- and a node's own
 * write is judged by the same call before it is written, so the writer and
 * every node applying the record agree.
 *
 * THE VERBS, for this node's own user (remote use is sec 535's stage 3):
 *
 *     set setting SCOPE KEY VALUE     VALUE the rest of the line, %XX undone
 *     remove setting SCOPE KEY        a clear, at this node's rank
 *     get setting SCOPE KEY           ok RANK VALUE, or `absent`
 *     list setting [FROM]             ok FROM SHOWN MORE, then each standing
 *                                     value as SCOPE,ABOUT,KEY,RANK,VERSION,VALUE
 *     get setting-by KEY              ok host|above KEYHEX OWN WHEN, whose word the
 *                                     value in force here is and since when, or
 *                                     `default` (sec 2197)
 *     list setting-holders KEY [FROM] ok VERSION FROM SHOWN MORE, then each of
 *                                     the user's other devices as
 *                                     HOST,HELD,AT (sec 811); a device whose
 *                                     last digest came before KEY's setter set
 *                                     anything of the estate's reads as
 *                                     behind until it next talks (sec 2093)
 *
 * SCOPE is `estate`, `host` (this node) or `host=KEYHEX` (another node, which
 * takes an admin's or a root's standing). RANK is `root`, `admin` or `host`.
 */

#ifndef FZN_NODE_SETTINGS_H
#define FZN_NODE_SETTINGS_H

#include <stddef.h>
#include <stdint.h>

#include "journal.h"
#include "rate.h"
#include "provision.h"
#include "../chain/authz.h"
#include "../local/vocabulary.h"
#include "../persist/persist.h"
#include "../state/setting.h"

/* Not a limit, sec 704: the settings are walked (`fzn_persist_each`), every
 * cell of every host and contact at every rank, thousands of them. Kept for
 * a caller that sized something by it; past 1024 rows the walk once failed
 * and the routing manifest came out empty. */
#define FZN_NODE_SETTINGS_ROWS 1024u

struct fzn_node_apply;

typedef enum fzn_node_settings_err {
	FZN_NODE_SETTINGS_OK = 0,
	FZN_NODE_SETTINGS_MALFORMED = -1, /* a null, or a key or value out of shape */
	FZN_NODE_SETTINGS_REFUSED = -2,   /* not a setting, or this setter may not set it */
	FZN_NODE_SETTINGS_STALE = -3,     /* older than the one standing at its rank */
	FZN_NODE_SETTINGS_BACKEND = -4,   /* the store refused, or cannot list */
	FZN_NODE_SETTINGS_JOURNAL = -5    /* the journal refused the record */
} fzn_node_settings_err_t;

const char *fzn_node_settings_err_str(fzn_node_settings_err_t err);

typedef struct fzn_node_settings {
	const fzn_persist_ops_t *store;
	const fzn_hash_ops_t *hash;
	/* What opens a setting: its `verify` is used. */
	const fzn_sign_ops_t *verify;
	/* WRITING, all three NULL on a node that only applies others': */
	fzn_node_journal_t *journal;
	const fzn_node_identity_t *id;
	/* What judges a rank, this node's own included. */
	struct fzn_node_apply *apply;
	/* The estate's root, which an estate-scoped setting is about. */
	const uint8_t *estate;
	uint64_t (*now)(void);
	/* WHAT `set setting` CHECKS a declared key against, sec 686: fuzznet's
	 * declarations and these extra ones; NULL for fuzznet's alone. */
	const struct fzn_node_schema *schema;
	/* THE USER'S OTHER DEVICES, sec 811, for `list setting-holders`: the
	 * i'th one's host key, its position on (`issuer`, `stream`) as its last
	 * digest told this node (0 when it named none), and when that digest
	 * came, ms (0: never heard). 0 past the last. NULL answers the verb
	 * unsupported. The daemon keeps a position only on the estate stream
	 * of a host that set an estate setting held when the digest came (sec
	 * 2093): of any other, 0. */
	int (*sibling_at)(void *ctx, size_t i, const uint8_t issuer[FZN_PUBKEY_LEN],
	                  uint32_t stream, uint8_t host[FZN_PUBKEY_LEN], uint64_t *received,
	                  uint64_t *heard_ms);
	void *siblings_ctx;
	/* A VALUE SEALED TO THIS HOST, sec 874: a host cell whose value opens
	 * FZN_NODE_SETTINGS_SEALED is opened by this into `out` (`cap`), its
	 * length, or 0 when it is sealed to another key. NULL leaves such a
	 * value unopened. */
	size_t (*unseal)(void *ctx, const uint8_t *value, size_t len, uint8_t *out, size_t cap);
	void *unseal_ctx;
	/* A VALUE NO VERB SHOWS, sec 1752: 1 for a key whose value `get setting
	 * here` refuses to say, opened or not. NULL for none. */
	int (*withheld)(const uint8_t *key, size_t key_len);
	/* A PERSON WROTE AN ESTATE CELL by `set setting` or `remove setting`, sec
	 * 895: `value` NULL for a clear, `seen` and `seen_by` the setting in force
	 * before it, 0 and NULL for none. What this node's own code writes is not
	 * told. May be NULL. */
	void (*decided)(void *ctx, const uint8_t *key, size_t key_len, const uint8_t *value,
	                size_t value_len, uint64_t seen, const uint8_t *seen_by);
	void *decided_ctx;
	/* A SETTING NEWER THAN THE ONE HELD WAS KEPT, sec 2225, whoever wrote it and
	 * however it came. It may write no setting. May be NULL. */
	void (*kept)(void *ctx, const fzn_setting_t *s);
	void *kept_ctx;
	/* THIS HOST'S PROFILE, sec 908: whether `rank` may change `key` on this
	 * host's own cell by `set setting`. NULL for every key. */
	int (*may_set)(void *ctx, const uint8_t *key, size_t key_len, fzn_setting_rank_t rank);
	void *may_set_ctx;
	/* A CLEAR THAT FOLLOWS THIS HOST'S PROFILE, sec 2117: for this host's own
	 * cell of `key`, 1 with the value the profile gives it in `value` (`cap`)
	 * and `*value_len` -- `remove setting` then writes that value, the
	 * default in force at once, and tells `followed` once it is written so
	 * the profile takes the cell as its own again and a revision moves it. 0
	 * for a key the profile gives no value: the clear is a clear. NULL, both,
	 * for every key. `follows_ctx` is handed to both. */
	int (*follows)(void *ctx, const uint8_t *key, size_t key_len, uint8_t *value, size_t cap,
	               size_t *value_len);
	void (*followed)(void *ctx, const uint8_t *key, size_t key_len, const uint8_t *value,
	                 size_t value_len);
	void *follows_ctx;
	/* HOW OFTEN `set setting` WRITES A CELL, sec 1034, when set: a write within
	 * the cell's window is held, the newest standing, answered `ok held`, and
	 * written as it would have been by `fzn_node_settings_due` once the window
	 * has passed. `held` told the first time a key is held after passing freely;
	 * `now_ms` the clock the windows run by. What this node's own code writes
	 * goes as before. */
	fzn_rate_t *rate;
	void (*held)(const uint8_t *key, size_t key_len);
	uint64_t (*now_ms)(void);
} fzn_node_settings_t;

/* A CELL'S WINDOW where its schema entry declares none (sec 1042): the floor. */
#define FZN_NODE_SETTINGS_EVERY_MS 1000u

/* THE HELD WRITES WHOSE WINDOW HAS PASSED at `now_ms`, written: how many, sec 1034.
 * The daemon calls it each pass. */
size_t fzn_node_settings_due(const fzn_node_settings_t *ns, uint64_t now_ms);
/* EVERY HELD WRITE stored now, its window or not, sec 1229: before stopping. */
size_t fzn_node_settings_flush(const fzn_node_settings_t *ns, uint64_t now_ms);

/* A SEALED VALUE's opening, sec 874: `box:` and the box in lower-case hex. */
#define FZN_NODE_SETTINGS_SEALED "box:"
#define FZN_NODE_SETTINGS_SEALED_LEN 4u

/*
 * WHETHER EVERY SETTING `setter` MADE, AS HELD HERE, STANDS UNDER A LINE,
 * sec 730: `stands` answers for each one's act (the hash of the setting as
 * signed). 1 when all do, or `setter` made none; 0 when one does not, or
 * the walk failed. What a vote's line drawn at the head this node holds is
 * checked against: a setting taken from reconciliation before its record
 * reached this node's journal sits past that head.
 */
int fzn_node_settings_setter_within(const fzn_node_settings_t *ns,
                                    const uint8_t setter[FZN_PUBKEY_LEN],
                                    int (*stands)(void *ctx, const uint8_t act[FZN_SUBJECT_LEN]),
                                    void *ctx);

/*
 * A SETTING SET ASIDE, sec 728: one stating a rank its setter is not yet
 * known here to hold, kept until it is, so the setter's stream goes on
 * past it rather than waiting on a standing that may never come -- a
 * device that was its own root before it joined states root on what it
 * wrote then. Kept in the settings' slot under a row no reader of a setting
 * takes for one. OK, or BACKEND.
 */
fzn_node_settings_err_t fzn_node_settings_park(const fzn_node_settings_t *ns,
                                               const uint8_t *bytes, size_t len);

/* A PARKED SETTING JUDGED AGAIN: 1 when it was taken and its row may go,
 * -1 when it never can be and its row may go, 0 to keep it. */
typedef int (*fzn_node_settings_judge_fn)(void *ctx, const uint8_t *bytes, size_t len);

/* Every parked setting handed to `judge`, and the rows it is done with
 * removed. `*taken` (may be NULL) counts the ones taken. A walk is skipped
 * while nothing is parked. OK, or BACKEND. */
fzn_node_settings_err_t fzn_node_settings_unpark(const fzn_node_settings_t *ns,
                                                 fzn_node_settings_judge_fn judge, void *ctx,
                                                 size_t *taken);

/* THE RANK `s` BELONGS AT, filed at `rank` now: `act` is what its setter's
 * standing is judged of. `rank` itself where nothing is known to change it. */
typedef fzn_setting_rank_t (*fzn_node_settings_rank_fn)(void *ctx, const fzn_setting_t *s,
                                                        const uint8_t act[FZN_SUBJECT_LEN], fzn_setting_rank_t rank);

/* THE ROWS FILED AGAIN, sec 2257, as who is in charge is another: each at the rank `belongs`
 * says, which was not known when it came; and of one setter's words for a cell at two ranks the
 * newest is left. So every host has each setting
 * at one rank, whichever of the two came to it first. `*moved` (may be NULL) counts the ones
 * at another rank now. OK, or BACKEND. */
fzn_node_settings_err_t fzn_node_settings_refile(const fzn_node_settings_t *ns, fzn_node_settings_rank_fn belongs,
                                                 void *ctx, size_t *moved);

/*
 * KEEP `bytes` (a setting, `len` bytes) at `rank`, already judged: OK when it
 * now stands at that rank or is the very setting standing, STALE when the one
 * standing supersedes it, REFUSED for bytes that do not open.
 */
fzn_node_settings_err_t fzn_node_settings_learn(const fzn_node_settings_t *ns,
                                                const uint8_t *bytes, size_t len,
                                                fzn_setting_rank_t rank);

/*
 * THE VALUE IN FORCE for the cell (`scope`, `about`, `key`): 1 with it in
 * `value` (FZN_SETTING_VALUE_MAX bytes), its length and its rank, or 0 when
 * no rank sets one -- the caller's default stands.
 */
int fzn_node_settings_get(const fzn_node_settings_t *ns, fzn_scope_t scope,
                          const uint8_t about[FZN_SUBJECT_LEN], const uint8_t *key,
                          size_t key_len, uint8_t *value, size_t *value_len,
                          fzn_setting_rank_t *rank);

/* A SCOPE AS THE VERBS WRITE IT -- `estate`, `host`, `host=KEYHEX` or
 * `group=NAME` -- into the scope and what it is about: 1, or 0. */
int fzn_node_settings_scope_of(const fzn_node_settings_t *ns, const uint8_t *w, size_t w_len,
                               fzn_scope_t *scope, uint8_t about[FZN_SUBJECT_LEN]);

/* THE SETTING IN FORCE for the cell, sec 873: 1 with its version and its
 * setter, or 0 when none stands. */
int fzn_node_settings_standing_of(const fzn_node_settings_t *ns, fzn_scope_t scope,
                                  const uint8_t about[FZN_SUBJECT_LEN], const uint8_t *key,
                                  size_t key_len, uint64_t *version,
                                  uint8_t setter[FZN_PUBKEY_LEN]);

/* WRITE A STAGED SETTING, sec 873: as `fzn_node_settings_write` sets the
 * cell, and beside it the revert -- the value in force before, or a clear
 * -- signed at one version past it, into `revert` (FZN_SETTING_MAX), not
 * journaled. OK with both, or as the write refuses. */
fzn_node_settings_err_t fzn_node_settings_write_staged(const fzn_node_settings_t *ns,
                                                       fzn_scope_t scope,
                                                       const uint8_t about[FZN_SUBJECT_LEN],
                                                       const uint8_t *key, size_t key_len,
                                                       const uint8_t *value, size_t value_len,
                                                       uint8_t *revert, size_t *revert_len);

/*
 * THE VALUE IN FORCE HERE for `key`, sec 868: this host's own cell; else
 * the cell of the first group in this host's `group/member` that sets one;
 * else the estate's. 1 with the value, its rank, and where it stood --
 * `*scope` and `about` (a group's id is its name, `fzn_scope_group_id`) --
 * or 0 when none sets it and the caller's default stands. A value sealed
 * to this host (sec 874) is answered opened; one this host cannot open is
 * -1, never a value read as though it were the plaintext.
 */
int fzn_node_settings_here(const fzn_node_settings_t *ns, const uint8_t *key, size_t key_len,
                           uint8_t *value, size_t *value_len, fzn_setting_rank_t *rank,
                           fzn_scope_t *scope, uint8_t about[FZN_SUBJECT_LEN]);

/* One value in force: its setting as it stands, and its rank. */
typedef void (*fzn_node_settings_each_fn)(void *ctx, const fzn_setting_t *s,
                                          fzn_setting_rank_t rank);

/*
 * EVERY VALUE IN FORCE, each once, to `each`, however many rows are held:
 * BACKEND when the store cannot walk. `each` must not write a setting.
 */
fzn_node_settings_err_t fzn_node_settings_each(const fzn_node_settings_t *ns,
                                               fzn_node_settings_each_fn each, void *ctx);
/* HOW OFTEN THIS PROCESS WALKED THEM ALL, sec 2141: a walk costs by the estate's
 * size, so one made by the clock is what an idle host of a large estate spends
 * itself on. */
uint64_t fzn_node_settings_walks(void);

/*
 * WHERE AN ESTATE SETTING STANDS AMONG THE USER'S DEVICES, sec 811: the
 * version of estate `key` in force here (0 for none), its setter, and the
 * sequence of the record that carried it in the setter's estate stream.
 * `*seq` is 0 when this node's store no longer holds that record; then
 * `*floor` is the lowest sequence of that stream it still holds (0 for
 * none), below which the record lies. 1, or 0 for no estate setting of
 * `key` in force.
 */
int fzn_node_settings_carried(const fzn_node_settings_t *ns, const uint8_t *key, size_t key_len,
                              uint64_t *version, uint8_t setter[FZN_PUBKEY_LEN], uint64_t *seq,
                              uint64_t *floor);

/*
 * WRITE A SETTING as this node: judged first (REFUSED when this node may not
 * set that cell), then signed at one past every version held for the cell
 * and no lower than the clock (sec 549), written into this node's estate
 * stream, and kept. `set` 0 is a clear.
 */
fzn_node_settings_err_t fzn_node_settings_write(const fzn_node_settings_t *ns,
                                                fzn_scope_t scope,
                                                const uint8_t about[FZN_SUBJECT_LEN],
                                                const uint8_t *key, size_t key_len, int set,
                                                const uint8_t *value, size_t value_len);

/* THE SAME, at a version later than `after` too: a word that has to stand over one
 * another host wrote in a cell of its own, whatever this host's clock says (sec
 * 2180). MALFORMED where nothing is later. */
fzn_node_settings_err_t fzn_node_settings_write_after(const fzn_node_settings_t *ns,
                                                      fzn_scope_t scope,
                                                      const uint8_t about[FZN_SUBJECT_LEN],
                                                      const uint8_t *key, size_t key_len, int set,
                                                      const uint8_t *value, size_t value_len,
                                                      uint64_t after);

/* THE SAME, as `set setting` writes: the change recorded for a decision made
 * apart (sec 895) too. At once, where the verb may hold a cell written again
 * within its window (sec 1034): for a caller whose `ok` has to be true when
 * it is said. */
fzn_node_settings_err_t fzn_node_settings_write_now(const fzn_node_settings_t *ns,
                                                    fzn_scope_t scope,
                                                    const uint8_t about[FZN_SUBJECT_LEN],
                                                    const uint8_t *key, size_t key_len, int set,
                                                    const uint8_t *value, size_t value_len);

/* A RETENTION RULE'S KEY, sec 541: `retention/` and 32 hex digits of a hash
 * of the rule's canonical text (`log/retain.h`), so one rule is one cell
 * however it was spelt. 0 when the hash refuses. */
#define FZN_NODE_SETTINGS_RULE_KEY_LEN (10u + 32u)
int fzn_node_settings_rule_key(const fzn_hash_ops_t *hash, const char *text, size_t len,
                               uint8_t key[FZN_NODE_SETTINGS_RULE_KEY_LEN]);

/* THIS HOST'S OLDER RULES INTO ITS SETTINGS, sec 541: each rule kept in
 * persist slot FZN_PERSIST_LOG_RULE (`log/rules.h`) written as the host
 * `about`'s setting, then taken out of the slot. A rule this node may not
 * write as a setting stays where it was. `*moved` counts the rules moved. */
fzn_node_settings_err_t fzn_node_settings_take_rules(const fzn_node_settings_t *ns,
                                                     const uint8_t about[FZN_SUBJECT_LEN],
                                                     size_t *moved);

/* THE ESTATE'S k AS A SETTING, sec 542: the estate cell `revocation/k`,
 * counted only when it is in force at a ROOT's rank -- k is a root's to set,
 * as sec 418 has it -- and only as a count from 1 to 255. `fallback`
 * otherwise: the older k records' resolution, or `--quorum`. */
#define FZN_NODE_SETTINGS_K_KEY "revocation/k"
uint8_t fzn_node_settings_quorum(const fzn_node_settings_t *ns, uint8_t fallback);

/* THE ROOT'S SETTING OF k AS IT STANDS HERE, sec 799: its signed bytes into
 * `out` (`cap`, FZN_SETTING_MAX will hold it), `*len` of them -- a set or a
 * clear -- for a contact to judge by. 0 when no root's setting of the cell
 * stands. */
int fzn_node_settings_k_setting(const fzn_node_settings_t *ns, uint8_t *out, size_t cap,
                                size_t *len);

/* WHERE A STORED ROW'S SETTING STARTS, for a reader of slot
 * FZN_PERSIST_SETTING that wants the signed setting and not this node's
 * head on it (sec 550): its offset in `row`, or 0 for a row of neither
 * shape. */
size_t fzn_node_settings_row_setting(const uint8_t *row, size_t len);

/* WHETHER THE ROW `row` OF SLOT FZN_PERSIST_SETTING STILL COUNTS, sec 1889: its setter's act
 * stands at the rank it is filed under, and none above it stands for its cell. A row a host
 * wrote as the root of an estate of its own, before it joined another, does not, and nobody
 * else holds it. 0 for one that will not read. */
int fzn_node_settings_row_counts(const fzn_node_settings_t *ns, const uint8_t row[FZN_PUBKEY_LEN]);

/*
 * FORGET THE CLEARS LEARNED BEFORE `older_than`, sec 549: a clear stands only
 * to stop an older set arriving late from putting its value back, and past
 * the journal's window no journal holds one to arrive -- a node away longer
 * rejoins by state transfer. `*forgot` counts them. A clear learned at a time
 * not known -- a row from before sec 549, or learned with no clock -- has its
 * window started now instead. Sets are never forgotten. MALFORMED with no
 * clock, list or remove in the store.
 */
fzn_node_settings_err_t fzn_node_settings_forget_clears(const fzn_node_settings_t *ns,
                                                        uint64_t older_than, size_t *forgot);

/* THE JOURNAL'S WINDOW AS A SETTING, sec 548: the estate cell
 * `journal/window`, in days from 1 to 36500, at whatever rank is in force --
 * an admin's estate setting is the estate's. FZN_NODE_SETTINGS_WINDOW_DAYS
 * otherwise, the holder's 60 of 2026-10-08. */
#define FZN_NODE_SETTINGS_WINDOW_KEY "journal/window"
#define FZN_NODE_SETTINGS_WINDOW_DAYS 60u
unsigned fzn_node_settings_window_days(const fzn_node_settings_t *ns);

/* HOW MANY HOSTS HOLD EACH ARCHIVED SEGMENT, sec 592: the estate cell
 * `archive/replicas`, a count from 1 to 16 at whatever rank is in force.
 * FZN_NODE_SETTINGS_REPLICAS otherwise, the holder's of 2026-10-10. An
 * archived segment held by fewer is not pruned here. */
#define FZN_NODE_SETTINGS_REPLICAS_KEY "archive/replicas"
#define FZN_NODE_SETTINGS_REPLICAS 2u
unsigned fzn_node_settings_replicas(const fzn_node_settings_t *ns);

/* HOW AN ARCHIVED SEGMENT IS CUT, sec 597: the estate cell
 * `archive/erasure`, `K+M` -- k data pieces and m parity, each at least 1
 * and k + m at most 32 -- at whatever rank is in force. The holder's 4 + 2
 * of 2026-10-11 otherwise, and on a value not of that shape. An estate of
 * fewer than k + m hosts keeps whole replicas instead (sec 592). */
#define FZN_NODE_SETTINGS_ERASURE_KEY "archive/erasure"
#define FZN_NODE_SETTINGS_ERASURE_K 4u
#define FZN_NODE_SETTINGS_ERASURE_M 2u
void fzn_node_settings_erasure(const fzn_node_settings_t *ns, unsigned *k, unsigned *m);

/* HOW LONG A KEEPER MAY BE SILENT BEFORE IT IS GONE, sec 601: the estate
 * cell `archive/gone`, a count and a unit -- `14d`, `36h`, `90m`, `30s` --
 * of at most ten years, at whatever rank is in force; in seconds. A keeper
 * not heard from for longer has its piece placed on another host. Fourteen
 * days otherwise, and on a value not of that shape. */
#define FZN_NODE_SETTINGS_GONE_KEY "archive/gone"
#define FZN_NODE_SETTINGS_GONE_S (14u * 86400u)
uint32_t fzn_node_settings_gone_s(const fzn_node_settings_t *ns);

/* A MEMBER'S ADDRESS AS A SETTING, sec 579: the host cell `net/address`,
 * `HOST PORT` -- a name or an address of 1 to 253 bytes of letters, digits
 * and `.-:`, a space, and a port from 1 to 65535 -- at whatever rank is in
 * force, so an admin may correct a member's. 1 with the host, NUL ended,
 * and the port; 0 when unset or not of that shape. Where a sibling is found
 * is a location, and changes without its pairing changing (`node/pair.h`),
 * so it is kept here rather than beside the pairing. */
#define FZN_NODE_SETTINGS_ADDRESS_KEY "net/address"
/* WHERE THIS HOST REACHES ANOTHER, sec 1891: `net/via/` and the first 16 bytes of its key in
 * hex, a setting of this host's own, HOST PORT; over the other's net/address. */
#define FZN_NODE_SETTINGS_VIA_PREFIX "net/via/"
#define FZN_NODE_SETTINGS_VIA_BYTES 16u
/* WHAT A HOST'S USER CALLS IT, sec 848: `list sibling` shows it. */
#define FZN_NODE_SETTINGS_NAME_KEY "host/name"
#define FZN_NODE_SETTINGS_HOST_MAX 253u
/* THAT WAY, where this host was told one: 1 with `host` and `port`. */
int fzn_node_settings_via(const fzn_node_settings_t *ns, const uint8_t about[FZN_SUBJECT_LEN],
                          char host[FZN_NODE_SETTINGS_HOST_MAX + 1u], uint16_t *port);
int fzn_node_settings_address(const fzn_node_settings_t *ns, const uint8_t about[FZN_SUBJECT_LEN],
                              char host[FZN_NODE_SETTINGS_HOST_MAX + 1u], uint16_t *port);

/* The verbs above; 0 for a request that is not one. */
size_t fzn_node_settings_local(void *ctx, fzn_origin_t origin, const fzn_request_t *request,
                               char *reply, size_t reply_cap);

#endif /* FZN_NODE_SETTINGS_H */
