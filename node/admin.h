/* fuzznet's own verbs, answered by a node about itself.
 *
 * `node/local.h` gives a node a local handler and `local/vocabulary.h` gives
 * fuzznet its verbs, and until this file no handler answered any of them: a
 * node with no consumer handler answered every line with its status, so
 * `add` and `status` got the same reply. This is the handler a node installs
 * when the verbs it serves are fuzznet's own. sec 378.
 *
 * WHAT IT SERVES:
 *
 *     status            the node's own status line (it returns 0, which is
 *                       how `node/local.h` asks the node to answer itself)
 *     add peer HEX      pair a device into the RUNNING node: `node/pair.h`,
 *                       then the live peer set is reloaded from the store,
 *                       and the answer is `ok FZN1:...`, the card
 *     remove peer KEY   un-pair one: the store forgets it and the live set
 *                       is reloaded, so its next frame finds no session
 *     list peer [FROM]  `ok TOTAL FROM KEY ...`, paged rather than cut
 *                       short, since sixty-four keys do not fit one line
 *     revoke peer KEY   revoke the grant this node gave KEY: `node/revoke.h`
 *                       issues the signed record, the running store takes
 *                       it, and it is saved. Any key, not only a current
 *                       peer -- a grant outlives the peer record it came
 *                       with. `ok KEY`, and `ok KEY already` when it was.
 *     list vote KEY     the votes this node holds against KEY, sec 737:
 *                       `ok K N ISSUER,standing|withdrawn ...`, K the
 *                       estate's k.
 *     remove revocation KEY
 *                       undo this node's revocation of KEY: the withdrawal is
 *                       minted, admitted and saved in the revocation's place
 *                       (`node/revoke.h`). `ok KEY`, or an error when this
 *                       node holds no revocation of KEY in force.
 *     add root KEY      make KEY a root, as this node's acting root: the
 *                       change is minted, logged and learned. `ok KEY`, or
 *                       an error when this node stands as no root (sec 409)
 *     remove root KEY [CUT]
 *                       remove root KEY at CUT, the id of the last entry of
 *                       its log to keep, or none of it standing without one
 *     add lost KEY [none|since=SECONDS|CUT]
 *                       KEY's device is lost or stolen, by the word of the
 *                       person at this host: refused here, what it did past
 *                       the cut undone here, its removals of your roots
 *                       included. No root signs it and it goes nowhere else.
 *                       `ok KEY KEPT|none DROPPED REMOVALS ROOTS acting|-`
 *                       (sec 1831)
 *     remove lost KEY   found: `ok KEY ROOTS acting|-`
 *     list lost [FROM]  `ok FROM SHOWN MORE KEY,AT,KEPT|none ...`
 *     grant admin KEY   grant KEY the estate's admin capability, as this
 *                       node's acting root or through its own admin chain:
 *                       `ok h<HOP> ...`, KEY's whole chain, which KEY installs
 *                       with `fuzznetd --set-admin`. A chain past two hops
 *                       will not fit a reply and is refused (sec 416)
 *     set quorum K      set the estate's k, 1 to 255, as this node's acting
 *                       root: minted, logged, learned, and the running store
 *                       takes the resolved k at once (sec 418)
 *     add confirm HOP   confirm the admin grant HOP, as this node's acting
 *                       root or as an admin: minted, admitted, saved and
 *                       served with the votes. `ok` (sec 416)
 *
 * Every other verb of fuzznet's, and any verb that is not, is answered
 * `unsupported` -- a node saying it does not serve a verb is a different fact
 * from its status, and answering status for `get` was a node saying "fine" to
 * a request it ignored.
 *
 * A MUTATING VERB NEEDS THE NODE'S OWN USER. `fzn_verb_mutates` answers it,
 * and a caller whose origin is not FZN_ORIGIN_SAME_USER -- a member of the
 * service group -- is answered `denied`. That is raidcfgd's rule, the reason
 * `local/vocabulary.h` exists: a group that may connect is not thereby a group
 * that may change the node. A deployment wanting group members to pair writes
 * its own handler with its own `fzn_verb_rule_t` table.
 *
 * THE STORE IS THE LIVE SET'S SOURCE. After pairing, the peers are reloaded
 * with `fzn_node_peers_load` rather than appended in memory, so what the node
 * serves is exactly what it would serve after a restart -- two ways to arrive
 * at one set would be two sets.
 */

#ifndef FZN_NODE_ADMIN_H
#define FZN_NODE_ADMIN_H

#include <stddef.h>
#include <stdint.h>

#include "../log/entry.h"
#include "local.h"
#include "pair.h"
#include "revoke.h"
#include "serve.h"
#include "contact_devices.h"

struct fzn_contact;

/* A retention rule, log/retain.h's, as the weigh hook takes it (sec 2069). */
struct fzn_retain_rule;

typedef struct fzn_node_admin {
	/* The running node. Its `peers` and `peer_count` are replaced after a
	 * pairing; its config supplies the root and the capability granted. */
	fzn_node_state_t *state;
	/* A writable view of the array `state->peers` points into, and its
	 * capacity. The state holds it as const, which is right for the loop
	 * that reads it and is why the one writer keeps its own handle. */
	fzn_node_peer_t *peers;
	size_t peers_cap;
	/* ROOM FOR `needed` PEERS, sec 704, asked when a reload finds more
	 * stored than `peers_cap`: the hook sets `peers` and `peers_cap` to
	 * storage as large and answers 1. NULL, and such a reload fails as
	 * any other would. */
	int (*peers_room)(void *ctx, size_t needed);
	void *peers_room_ctx;
	/* ROOM FOR `list contact`, sec 704: a sorted page needs every contact
	 * at once. NULL, and the admin keeps FZN_CONTACTS_MAX of its own; the
	 * hook, asked for `needed`, sets `contacts` and `contacts_cap` to
	 * storage as large and answers 1. */
	struct fzn_contact *contacts;
	size_t contacts_cap;
	int (*contacts_room)(void *ctx, size_t needed);
	void *contacts_room_ctx;
	/* WHETHER A CONTACT'S OWN FIRST HOST WAS TAKEN BACK by that contact's estate, sec
	 * 1864: its key goes on naming the contact and speaks for them no more. NULL, and
	 * none was. */
	int (*contact_first_gone)(void *ctx, const uint8_t contact[FZN_PUBKEY_LEN]);
	void *contact_first_gone_ctx;
	/* WHETHER THIS HOST IS YET TO HEAR which devices were taken back, sec 2331
	 * (`node/unheard.h`): whoever asks as a contact, or as a member of a group, is told to
	 * ask again. NULL, and it has. */
	int (*contacts_wait)(void *ctx);
	void *contacts_wait_ctx;
	/* A LIST KEPT WHILE NOTHING MOVES, sec 927: a page costs a sort of every contact,
	 * so 20000 contacts cost 1430 sorts. The hook answers a number that moves with
	 * any contact written; NULL lists afresh each page. */
	uint64_t (*contacts_stamp)(void *ctx);
	uint64_t contacts_stamped;
	size_t contacts_stamped_n;
	int contacts_stamp_held;
	/* ROOM FOR THE ROSTER, sec 704: a contact's add or removal that found
	 * a roster table full asks once, and is written again when the hook
	 * has given `nr` larger tables (`fzn_node_roster_use`) and answers 1.
	 * NULL, and the write is refused as full. */
	int (*roster_room)(void *ctx, struct fzn_node_roster *nr);
	void *roster_room_ctx;
	const fzn_node_identity_t *id;
	const fzn_persist_ops_t *store;
	/* How long a card stays worth accepting, from when it is made. */
	uint64_t card_lifetime;
	/* WHERE THIS NODE IS REACHED, sec 671, or NULL: 1 with its host, NUL
	 * ended, and port -- its own `net/address` -- for the card `add peer`
	 * makes to carry, so the device joining with it needs nothing beside
	 * it; 0 for none set, and the card says nowhere. */
	int (*address)(void *ctx, char host[FZN_PROVISION_HOST_MAX + 1u], uint16_t *port);
	void *address_ctx;
	/* The running revocation store, the one `state->config.revocations`
	 * points at; NULL and `revoke` is unsupported. */
	fzn_revocation_store_t *revocations;
	/* This node's right to grant: NULL when it is the estate root, its
	 * chain from the root once it has joined one (`node/pair.h`). */
	const fzn_node_authority_t *authority;
	/* The estate's roots this node holds (`node/roots.h`), or NULL: then
	 * `add root` and `remove root` are unsupported and nothing is logged.
	 * sec 409. */
	struct fzn_node_roots *roots;
	/* This node's admin chain (`node/revoke.h`), or NULL: then it grants
	 * and confirms only as a root, and votes on `authority`. sec 416. */
	fzn_node_admin_chain_t *admin_chain;
	/* THE CONTACTS AS THE USER'S ROSTER (`node/roster.h`), sec 489, or
	 * NULL: then a contact is a name on this node alone, as before. With
	 * it, `add contact` and `remove contact` write roster records signed
	 * by this node, a contact is served while the roster says it is ACTIVE
	 * -- judged against `revocations` and its k -- and `list contact`
	 * marks the ones that are not. `rng` mints an add's incarnation. */
	struct fzn_node_roster *roster;
	/* The successions this node holds, sec 499: what `add succession`
	 * mints and confirms, and `list succession` reads. NULL for none, and
	 * the verbs then say so. */
	struct fzn_node_successions *successions;
	/* GROUPS, sec 626: their verbs, or NULL for a node that keeps none. */
	const struct fzn_node_groups *groups;
	const fzn_random_ops_t *rng;
	/* Long notes' texts (`node/shelf.h`), or NULL: then `put`, `fetch` and
	 * `get text` are unsupported and the remote hop answers no blob
	 * message. Hooks rather than the shelf itself, because the shelf is
	 * built only where spool files are and this module is built always.
	 * Each returns 0 for what is not its own. sec 424. */
	size_t (*text_local)(void *ctx, fzn_origin_t origin, const fzn_request_t *request,
	                     char *reply, size_t reply_cap);
	size_t (*text_remote)(void *ctx, const uint8_t *request, size_t request_len,
	                      uint8_t *reply, size_t reply_cap);
	void *text_ctx;
	/* The node's files (`node/files.h`), or NULL: then `put file`, `get
	 * file`, `remove file` and `list file` are unsupported. A hook, as the
	 * texts are, for the same reason. sec 490. */
	size_t (*files_local)(void *ctx, fzn_origin_t origin, const fzn_request_t *request,
	                      char *reply, size_t reply_cap);
	/* A CONTACT'S FILE REQUEST, sec 493: answered only for a file public
	 * or shared with `sender`, or 0. And a grantee's rows gone, for a
	 * group removed. NULL serves a contact no file. */
	size_t (*files_shared)(void *ctx, const uint8_t *sender, const uint8_t *request,
	                       size_t request_len, uint8_t *reply, size_t reply_cap);
	int (*files_forget)(void *ctx, const uint8_t *grantee);
	void *files_ctx;
	/* The node's notes (`node/notes.h`), or NULL: then the note verbs are
	 * unsupported. A hook, as the texts are, so admin keeps no notes
	 * state of its own. Returns 0 for what is not its own. sec 431. */
	size_t (*notes_local)(void *ctx, fzn_origin_t origin, const fzn_request_t *request,
	                      char *reply, size_t reply_cap);
	/* A notes sync message from a peer (`notes/sync.h`), served before
	 * the verbs as a text's blob message is. 0 for what is not one.
	 * `shared` is set for a contact's request under the share capability
	 * (sec 436), which reaches only this hook and only what is shared
	 * with `sender`. */
	size_t (*notes_remote)(void *ctx, const uint8_t *sender, int shared, const uint8_t *request,
	                       size_t request_len, uint8_t *reply, size_t reply_cap);
	void *notes_ctx;
	/* The node's conversations (`node/messages.h`), or NULL: then the
	 * message verbs are unsupported. `messages_remote` answers a member's
	 * GIVE and WANT of conversation keys, and is never asked by a
	 * contact. Each returns 0 for what is not its own. sec 527. */
	size_t (*messages_local)(void *ctx, fzn_origin_t origin, const fzn_request_t *request,
	                         char *reply, size_t reply_cap);
	size_t (*messages_remote)(void *ctx, const uint8_t *sender, const uint8_t *request,
	                          size_t request_len, uint8_t *reply, size_t reply_cap);
	void *messages_ctx;
	/* The estate's configuration (`node/settings.h`), or NULL: then the
	 * setting verbs are unsupported. sec 540. */
	size_t (*settings_local)(void *ctx, fzn_origin_t origin, const fzn_request_t *request,
	                         char *reply, size_t reply_cap);
	void *settings_ctx;
	/* A HOST'S RECORDS (`node/records.h`), or NULL: then the record verbs
	 * are unsupported. sec 814. */
	size_t (*records_local)(void *ctx, fzn_origin_t origin, const fzn_request_t *request,
	                        char *reply, size_t reply_cap);
	void *records_ctx;
	/* AN EXTENSION'S VERBS, sec 673, or NULL: asked last, for a verb every
	 * handler above declined -- a daemon's commands on their way into
	 * fuzznet (`node/daemon.h`). A reply not in the reply vocabulary is
	 * answered `error` in its place. */
	size_t (*extension_local)(void *ctx, fzn_origin_t origin, const fzn_request_t *request,
	                          char *reply, size_t reply_cap);
	/* THE SAME, handed the caller's credentials too (sec 849); asked in
	 * place of `extension_local` where set. */
	size_t (*extension_local_from)(void *ctx, fzn_origin_t origin, const fzn_peer_t *peer,
	                               const fzn_request_t *request, char *reply,
	                               size_t reply_cap);
	/* AND ITS REMOTE REQUESTS, sec 674 and 1085: those of FZN_CMD_EXTENSION,
	 * any SUBCMD, and nothing else; NULL, and one such is `unsupported`. */
	size_t (*extension_remote)(void *ctx, const uint8_t *sender, int contact,
	                           const uint8_t *request, size_t request_len, uint8_t *reply,
	                           size_t reply_cap);
	void *extension_ctx;
	/* The same settings, typed, which the retention verbs write once this
	 * node has them (sec 541); NULL keeps the older record kinds. */
	struct fzn_node_settings *settings;
	/* TOLD OF EVERY VERB AN ADMIN RAN HERE REMOTELY, sec 543: who, and the
	 * verb and its subject -- not the rest of the line, which may carry a
	 * key or a secret. NULL tells nobody. */
	void (*remote_ran)(void *ctx, const uint8_t *sender, const uint8_t *verb_and_subject,
	                   size_t len);
	void *remote_ran_ctx;
	/* A JOURNAL MESSAGE from a member, sec 501 (`record/exchange.h`):
	 * answered from this node's journal, or 0 to fall through. NULL keeps
	 * no journal. Never a contact's: the estate's acts are the estate's. */
	size_t (*journal_remote)(void *ctx, const uint8_t *request, size_t request_len,
	                         uint8_t *reply, size_t reply_cap);
	void *journal_ctx;
	/* A RECONCILIATION MESSAGE from a member, sec 551
	 * (`node/reconcile.h`): answered from what this node holds of the
	 * estate's state, or 0 to fall through. NULL serves none. Never a
	 * contact's, for the journal's reason. `sender` is the caller, whose
	 * retention capability decides which append-only data it is served
	 * (sec 567). */
	size_t (*holdings_remote)(void *ctx, const uint8_t *sender, const uint8_t *request,
	                          size_t request_len, uint8_t *reply, size_t reply_cap);
	void *holdings_ctx;
	/* A contact's text request (`spool/message.h`), sec 438: answered only
	 * for the texts of notes shared with `sender`, or 0. NULL serves a
	 * contact no texts. */
	size_t (*text_shared)(void *ctx, const uint8_t *sender, const uint8_t *request,
	                      size_t request_len, uint8_t *reply, size_t reply_cap);
	void *text_shared_ctx;
	/* Set when `add received` or `remove received` changed which shares
	 * this node pulls, for a daemon to reload them; the daemon clears it.
	 * sec 437. */
	int received_fresh;
	/* A REQUEST THAT CAME WITH ITS CAUSES, sec 462: the envelope
	 * (`log/cause.h`) is taken off before anything else, and this is told
	 * who asked and for which entries, so the node can log its answer as
	 * caused by them. NULL: the envelope is still taken off, and nothing
	 * is told. */
	void (*caused)(void *ctx, const uint8_t *sender, const fzn_entry_name_t *cause,
	               const fzn_entry_name_t *origin);
	void *caused_ctx;
	/* A MEMBER'S QUERY FOR THIS HOST'S LOG (`log/gather.h`), sec 463:
	 * answered, or refused, as the host's log scope says -- which is the
	 * hook's to know. 0 for what is not one. A contact's request never
	 * reaches it. */
	size_t (*logs_remote)(void *ctx, const uint8_t *sender, const uint8_t *request,
	                      size_t request_len, uint8_t *reply, size_t reply_cap);
	void *logs_ctx;
	/* HOW HARD THIS HOST WORKS, asked by a member, or a member's sent because
	 * this host asked (`node/load_watch.h`), sec 1867. 0 for what is neither. */
	size_t (*load_remote)(void *ctx, const uint8_t *sender, const uint8_t *request,
	                      size_t request_len, uint8_t *reply, size_t reply_cap);
	void *load_ctx;
	/* A MEMBER'S WORD that what it refused for its connection's sake it serves now
	 * (`node/metered.h`), sec 2400. 0 for what is not one. */
	size_t (*metered_word)(void *ctx, const uint8_t *sender, const uint8_t *request,
	                       size_t request_len, uint8_t *reply, size_t reply_cap);
	void *metered_ctx;
	/* A FILE CATALOG ASKED FOR BY A MEMBER, sec 2056: a FZN_CMD_CATALOG
	 * request between hosts, answered or refused by the hook as this host's
	 * grants say; 0 for what is not one. Contacts never reach it. */
	size_t (*file_catalog_remote)(void *ctx, const uint8_t *sender, const uint8_t *request,
	                         size_t request_len, uint8_t *reply, size_t reply_cap);
	void *file_catalog_ctx;
	/* `get routing`, sec 611: this estate's routing manifest, answered to a
	 * member always and to a contact (`contact` 1) as the estate's
	 * `routing/advertise` says -- the hook's to know. 0 for what is not
	 * one. */
	size_t (*routing_remote)(void *ctx, const uint8_t *sender, int contact,
	                         const uint8_t *request, size_t request_len, uint8_t *reply,
	                         size_t reply_cap);
	void *routing_ctx;
	/* A LINE A CONTACT DELIVERS, sec 613: filed or refused by the hook,
	 * which knows whether this host keeps messages. `sender` is the
	 * contact the request speaks for -- the sender, or the owner of the
	 * contact device it is (sec 614) -- and the conversation the line is
	 * filed under. 0 for what is not one. Contacts only. */
	size_t (*messages_contact)(void *ctx, const uint8_t *sender, const uint8_t *request,
	                           size_t request_len, uint8_t *reply, size_t reply_cap);
	void *messages_contact_ctx;
	/* THE DEVICE that hook is answering, while it is: which of the contact's
	 * delivered the line, noted for sec 2043. */
	const uint8_t *messages_contact_from;
	/* A CONTACT'S OFFER OF ITS USER'S DEVICES, or its query for this
	 * estate's hosts, sec 614: `owner` is the contact the sender speaks
	 * for. 0 for what is not one. Contacts only; a member's query for the
	 * contact devices kept goes to the same hook with `owner` NULL. */
	size_t (*contact_devices)(void *ctx, const uint8_t *owner, const uint8_t *request,
	                          size_t request_len, uint8_t *reply, size_t reply_cap);
	void *contact_devices_ctx;
	/* THE HOST that hook is answering, while it is, when `owner` is a contact. */
	const uint8_t *contact_devices_from;
	/* AND WHEN IT IS A MEMBER of this estate, `owner` NULL: a request passed on between a
	 * person's own devices says by it who has it already (sec 2335). */
	const uint8_t *contact_devices_member;
	/* A FRAME TO RELAY, sec 622: forwarded or refused by the hook, which
	 * holds the switch, the quota and where the target was seen. Asked of
	 * any peer granted, member or contact; 0 for what is not one. */
	size_t (*relay_remote)(void *ctx, const uint8_t *sender, const uint8_t *request,
	                       size_t request_len, uint8_t *reply, size_t reply_cap);
	void *relay_ctx;
	/* A CONTACT NAMED, OR ITS NAME FORGOTTEN (`name` NULL), sec 699: told
	 * once the contact list has taken it, so the hook can carry the name
	 * -- the user's -- to the estate's other hosts. */
	void (*contact_named)(void *ctx, const uint8_t key[FZN_PUBKEY_LEN], const char *name,
	                      size_t name_len);
	void *contact_named_ctx;
	/* A CONTACT THIS ROSTER NEVER HELD, ADDED BY THIS HOST, sec 1231: told
	 * once the add is written, so a default given to a new contact is given
	 * once, by the host that made it one -- never on a record learned from
	 * a peer, and never on a contact added back after it was removed. */
	void (*contact_first)(void *ctx, const uint8_t key[FZN_PUBKEY_LEN]);
	void *contact_first_ctx;
	/* AND ONE THIS HOST REMOVES, sec 1244: told once the removal is
	 * written, so what this user granted it can go. */
	void (*contact_gone)(void *ctx, const uint8_t key[FZN_PUBKEY_LEN]);
	void *contact_gone_ctx;
	/* WHAT THE ESTATE'S RULES SAY of `sender` running this node's verbs, sec 1888: 1 it may,
	 * 0 it may not, -1 they say nothing and `remote/admin` decides as it did. NULL, -1. */
	int (*remote_rule)(void *ctx, const uint8_t sender[FZN_PUBKEY_LEN]);
	void *remote_rule_ctx;
	/* WHAT A RETENTION RULE WEIGHS, sec 2069: asked before `add retention`
	 * or `add estate-retention RULE` writes it, `rule` the parsed line. A
	 * reply written (its length) refuses the rule as too heavy, saying the
	 * estimate; 0 lets it be added. Not asked of `add ... force RULE`,
	 * which is the person's word that it is meant. NULL: never asked. */
	size_t (*weigh)(void *ctx, int estate, const struct fzn_retain_rule *rule, char *reply, size_t cap);
	void *weigh_ctx;
	/* TOLD OF A RETENTION RULE TAKEN OUT here, this host's or the estate's, sec 2289: what was
	 * said of it by its id -- suspended, kept running -- is over where nothing holds it still,
	 * and the same rule made again runs. May be NULL. */
	void (*rule_gone)(void *ctx, const struct fzn_retain_rule *rule);
	void *rule_gone_ctx;
} fzn_node_admin_t;

/* A GROUP'S SHARES FORGOTTEN, notes and files, as `fzn_node_groups_t.forget`
 * wants: when this host forgets the group, so that a group made again
 * inherits nothing (sec 478). `ctx` is the admin. 1 when every row went. */
int fzn_node_admin_group_forget(void *ctx, const uint8_t *id);

/* WHETHER `sender` MAY RUN THIS HOST'S VERBS FROM ANOTHER, sec 543:
 * `remote/admin` in force here as on, and `sender` standing as an admin or a
 * root. What the remote hop asks, for a caller that brings a line some other
 * way (sec 1834). */
int fzn_node_admin_remote_allowed(const fzn_node_admin_t *admin, const uint8_t sender[FZN_PUBKEY_LEN]);

/* Whether `key` is inside this node's estate as `admin` sees it -- itself,
 * a root that stands, a node paired to it -- so never a contact. sec 489
 * names arrivals with it. */
int fzn_node_admin_is_member(const fzn_node_admin_t *admin, const uint8_t key[FZN_PUBKEY_LEN]);

/* A ROSTER RECORD THIS NODE WROTE, logged as its act when it writes as its
 * own acting root -- a `fzn_node_roster_t.wrote`, `ctx` the admin. 1 when
 * logged, or when the node is no root acting with its identity. sec 489. */
int fzn_node_admin_log_roster(void *ctx, const uint8_t *record, size_t len);

/* A `fzn_node_local_handler_t`; `ctx` is a `fzn_node_admin_t`. */
size_t fzn_node_admin_handle(void *ctx, fzn_authz_verdict_t verdict, fzn_origin_t origin,
                             const fzn_peer_t *peer, const fzn_request_t *request,
                             char *reply, size_t reply_cap);

/* PAIR AN INVITED DEVICE, sec 896: the host of `prekey` paired into the running
 * node as `add peer` pairs one, its card into `card`, however long, for the
 * caller to send in parts. 1, or 0 with `*why` (may be NULL). */
int fzn_node_admin_pair_invited(fzn_node_admin_t *admin,
                                const uint8_t prekey[FZN_PREKEY_LEN_TOTAL], int delegable,
                                uint8_t *card, size_t card_cap, size_t *card_len,
                                const char **why);

/* PAIR A SIBLING, sec 579: the host of `prekey` (a prekey record a member of
 * this estate carried) paired into the running node as `add peer` pairs a
 * device -- saved, served from now, its grant logged in this node's stream
 * -- with no card printed, since the sibling builds its side from the grant
 * (`fzn_node_pairing_from_grant`). 1 paired; 0 when this node already serves
 * that host, which is left as it is; -1 when it would not, with `*why`
 * (may be NULL) saying why. This node's own prekey is -1. */
int fzn_node_admin_pair_sibling(fzn_node_admin_t *admin,
                                const uint8_t prekey[FZN_PREKEY_LEN_TOTAL], const char **why);

/* PAIR A SIBLING BY ITS MEMBERSHIP, sec 976: as `fzn_node_admin_pair_sibling`,
 * served from now, but its authority `chain` -- its own, `hop_count` hops from
 * the estate's root (`fzn_node_pair_member`) -- and no grant minted or logged,
 * so an estate holds a grant a member and not one a pair. 1, 0 or -1 as
 * there. */
int fzn_node_admin_pair_sibling_member(fzn_node_admin_t *admin,
                                       const uint8_t prekey[FZN_PREKEY_LEN_TOTAL],
                                       const uint8_t (*chain)[FZN_HOP_LEN], size_t hop_count,
                                       const char **why);

/* PAIR A CONTACT'S DEVICE, sec 614: `d`, verified by the caller, paired
 * into the running node for the share capability as `grant share` pairs a
 * contact's node -- granted by this node's own key, saved, served from now
 * -- with no card, since the device builds its side from this node's
 * prekey. 1 paired; 0 when this node already serves that key, which is
 * left as it is; -1 when it would not -- this node shares nothing, the
 * owner is no standing contact, or the device is a member here -- with
 * `*why` (may be NULL) saying why. */
int fzn_node_admin_pair_contact_device(fzn_node_admin_t *admin, const fzn_contact_device_t *d,
                                       const char **why);

/* PAIR A CLIENT, sec 1928: an app's key, from its prekey record, granted this node's share
 * capability from this node's own key as a contact's device is, and so known to no other host
 * and no member anywhere. `card` its card, as `--accept` takes one. 1 paired; -1 with `*why`
 * for a record that is none, a member, or a key paired here already. NOT FROM INSIDE A
 * REQUEST, as below. */
int fzn_node_admin_pair_client(fzn_node_admin_t *admin, const uint8_t record_bytes[FZN_PREKEY_LEN_TOTAL], uint8_t *card,
                               size_t card_cap, size_t *card_len, const char **why);

/* UN-PAIR A CONTACT'S DEVICE, sec 776: one its owner revoked. The store
 * forgets the peer and the running set reloads, as `remove peer` does; a
 * member of this estate is never un-paired this way. 1 un-paired, 0 when no
 * such peer is served or it is a member, -1 when the store or the reload
 * failed. NOT FROM INSIDE A REQUEST: the reload moves the peer set the
 * request being answered points into (sec 614). */
int fzn_node_admin_unpair_contact_device(fzn_node_admin_t *admin,
                                         const uint8_t key[FZN_PUBKEY_LEN]);

/* PAIR A HOST OF A MEMBER of one of this user's groups, sec 630, as a
 * contact's device is: its record is its group's HOST act's signer, and a
 * held group must list it for that owner, both of them members. Answers as
 * `fzn_node_admin_pair_contact_device`. */
int fzn_node_admin_pair_group_host(fzn_node_admin_t *admin, const fzn_contact_device_t *d,
                                   const char **why);

/* THE CONTACT `sender` SPEAKS FOR, sec 614: itself when it is a contact
 * still standing, or the owner of the contact device kept under its key
 * when that owner stands; into `owner`. 0 when it is neither. */
int fzn_node_admin_contact_of(const fzn_node_admin_t *admin, const uint8_t sender[FZN_PUBKEY_LEN],
                              uint8_t owner[FZN_PUBKEY_LEN]);

/* ADD `key` AS A CONTACT NAMED `name`, sec 617: what `add contact` does --
 * named here, and an add on the estate's roster -- for a key that is no
 * member. 0 added; -2 for a name that is no contact name; -3 when this
 * node has no standing to write the roster; -1 otherwise, with `*why` (may
 * be NULL) saying why. */
int fzn_node_admin_contact_add(fzn_node_admin_t *admin, const uint8_t key[FZN_PUBKEY_LEN],
                               const char *name, size_t name_len, const char **why);

/* REMOVE CONTACT `key`, sec 1167: what `remove contact NAME` does once the
 * name is found -- a removal on the estate's roster, which suspends it on
 * every member, and its name gone here. 0 removed; -3 when this node has
 * no standing to write the roster; -1 otherwise, `*why` (may be NULL)
 * saying why. */
int fzn_node_admin_contact_remove(fzn_node_admin_t *admin, const uint8_t key[FZN_PUBKEY_LEN],
                                  const char **why);

/* WHETHER `key` WAS A CONTACT AND WAS REMOVED, sec 616: suspended or
 * retired on the estate's roster -- not merely a key no contact holds. A
 * node with no roster knows of no removal. */
int fzn_node_admin_contact_removed(const fzn_node_admin_t *admin,
                                   const uint8_t key[FZN_PUBKEY_LEN]);

/* WHETHER `key` IS A CONTACT STILL STANDING: in this node's contact list,
 * and active on the estate's roster where there is one (secs 454, 489). A
 * removed contact is suspended: served nothing (the remote hook), and its
 * shares pulled no further (fuzznetd, sec 576), what was received kept. */
int fzn_node_admin_contact_stands(const fzn_node_admin_t *admin,
                                  const uint8_t key[FZN_PUBKEY_LEN]);

/*
 * The same verbs to a REMOTE caller, as `fzn_node_state_t.on_remote`; `ctx` is
 * a `fzn_node_admin_t`. sec 381.
 *
 * ONE GRAMMAR ON BOTH HOPS, because sec 2 has every node speak "the same
 * language" with "only minor role differences": a request payload is a line
 * of `local/vocabulary.h`'s grammar and the reply is a reply line, the same
 * bytes a local caller sends and reads. The minor difference is authority.
 *
 * A REMOTE CALLER MAY NOT CHANGE THE NODE. Its capability grants it the use of
 * this node; it does not make it the node's own user, and a mutating verb
 * that a group member is refused locally is not granted to a device over the
 * network. `status` and `list peer` are served; anything mutating is
 * `denied`, and anything else `unsupported`.
 *
 * A DENIED OR DROPPED CALLER GETS NOTHING. The node calls this for DENIED as
 * well as GRANTED (`node/serve.h`), and answering a caller the chain refused
 * would tell a stranger which node it reached; silence is the answer
 * `node/remote.h` already gives one whose frames never opened.
 */
size_t fzn_node_admin_remote(void *ctx, fzn_node_remote_result_t result,
                             const fzn_opened_t *req, uint8_t *reply, size_t reply_cap);

/* EVERY CONTACT OF THIS USER, as `list contact` lists them, sec 1162: KEY
 * their root key, NAME this user's for them, STANDING where they stand on
 * the roster (sec 489). 1 once each was handed over, 0 when the contacts
 * did not read. */
enum {
	FZN_NODE_CONTACT_ACTIVE = 0,
	FZN_NODE_CONTACT_SUSPENDED = 1,
	FZN_NODE_CONTACT_RETIRED = 2,
	FZN_NODE_CONTACT_ABSENT = 3
};
int fzn_node_admin_contacts_each(fzn_node_admin_t *admin,
                                 void (*each)(void *ctx, const uint8_t key[FZN_PUBKEY_LEN],
                                              const char *name, size_t name_len, unsigned standing),
                                 void *ctx);

#endif /* FZN_NODE_ADMIN_H */
