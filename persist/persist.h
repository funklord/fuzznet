#ifndef FZN_PERSIST_H
#define FZN_PERSIST_H

/*
 * What must survive a restart, and the seam that makes it survive.
 *
 * WHY THIS EXISTS. Nine types in this library are caller-owned and live only
 * in memory. Until this file, nothing said which of them MUST outlive the
 * process -- and getting that wrong is silent. A consumer that does not
 * persist `fzn_trust_t` restarts with no anchor and adopts whatever root it
 * is next told about, which is the whole of trust-on-first-use gone, with no
 * error anywhere. That is `chain/authz.h`'s hazard one layer up: absence
 * reading as not-required, where the absent thing is a file.
 *
 * The gap existed because storage was out of scope, so nobody owned the
 * contract. Scope is not the same as silence: a library may decline to WRITE
 * a file and still owe a statement of what belongs in one.
 *
 * THE CORE STILL DOES NOT ALLOCATE OR WRITE. This module is a seam and a
 * serialisation; `persist/persist_file.c` is a default backend beside it,
 * separately compiled and separately disableable. A target with no
 * filesystem drops the backend and keeps everything else. A target with no
 * heap is unaffected either way -- nothing here allocates.
 *
 * AND A CONSUMER SHOULD NOT HAVE TO INVENT THE FORMAT. Two consumers
 * persisting `fzn_trust_t` by copying the struct would be two consumers
 * writing a memory layout to disk, which breaks on the first compiler that
 * pads differently. The pack and open functions below are the format, and
 * they are the library's for the same reason `fzn_chain_pack` is: a reader
 * with no writer is a writer everybody invents.
 */

#include <stddef.h>
#include <stdint.h>

#include "../prekey/prekey.h"
#include "../ratchet/ratchet.h"
#include "../session/agree.h"
#include "../trust/trust.h"

/*
 * WHAT LOSS COSTS, PER TYPE. This table is the reason the file exists and is
 * ordered by what happens when a consumer gets it wrong.
 *
 *   the identity seed    MUST. It IS the host: the key every capability
 *                        this host minted chains to, and the key its peers
 *                        pinned. Losing it makes a different host with the
 *                        same name, and nothing re-derives it. It was in
 *                        neither list here -- `chain.h` kept secrets out of
 *                        this library by design and the inventory followed,
 *                        until sec 136 had a node generate its identity and
 *                        something had to store what it generated. sec 375.
 *   fzn_trust_t          MUST. Losing the anchor means the next root offered
 *                        is adopted. Silent, and it is the whole TOFU
 *                        protection.
 *   fzn_agree_secret_t   MUST, for a host that publishes a prekey. Losing it
 *                        loses every message sealed to that prekey while the
 *                        host was away -- which is the reboot survivability
 *                        the whole session design was chosen for.
 *   fzn_prekey_peer_t    MUST, per pinned peer. Losing it re-pins on first
 *                        use, silently accepting a key the host had already
 *                        committed against.
 *   fzn_ratchet_chain_t  MUST, per direction per peer, and SEE THE ORDERING
 *                        BELOW -- this is the one where persisting at the
 *                        wrong moment is worse than not persisting at all.
 *   fzn_node_peer_t      MUST, per remote peer a node serves. Losing it
 *                        leaves `fuzznetd` bound and serving NOBODY -- the
 *                        session keys and the capability chain came from an
 *                        out-of-band pairing card, so nothing re-derives
 *                        them and every device must be paired again. It was
 *                        absent from BOTH lists here until sec 366, which is
 *                        this file's own hazard in this file: absence
 *                        reading as not-required. Packed by
 *                        `node/peer_persist.h` rather than below, because
 *                        the type lives behind the generated schema and
 *                        this header does not.
 *   fzn_node_pairing_t   MUST, per node a DEVICE is paired to -- the same
 *                        pairing seen from the other side. Losing it leaves
 *                        the device holding no session keys for a node that
 *                        still holds its peer, so the node answers a device
 *                        that can no longer ask. Absent from both lists until
 *                        sec 377, the third time this inventory has missed a
 *                        pairing half. Packed by `node/pair.h`.
 *   issued revocations   MUST, per grantee a node has revoked. The store
 *                        below says revocations are refilled from
 *                        manifests, which is true of those LEARNED; one a
 *                        node ISSUED exists only here, and losing it
 *                        re-admits the device on the next start. Kept as the
 *                        signed record, since the store keeps no record to
 *                        save. `node/revoke.h`, sec 380.
 *   learned revocations  RETIRED with slot 10, sec 509: a root's vote
 *                        arrives in the journal like any other and is kept
 *                        with the learned votes in slot 11.
 *
 * Recoverable rather than required, and deliberately not served here:
 *
 *   fzn_state_t          rebuilt by replaying records. Persisting it is a
 *   fzn_journal_t        cache, and the journal decides what to re-fetch.
 *   fzn_revocation_store_t  refilled from manifests; sec 13d is the design.
 *                        A node refills it from the records in slots 9 and
 *                        11 instead, secs 380 and 399.
 *   fzn_reasm_t          in-flight message fragments. Losing them costs a
 *                        retransmission and nothing else.
 *   fzn_replay_window_t  losing it widens the window a replay can use until
 *                        it refills. A consumer that cares persists it; the
 *                        failure is bounded and loud rather than silent.
 */

/*
 * THE ORDERING RULE FOR RATCHET CHAINS, WHICH IS ASYMMETRIC AND IS THE MOST
 * DANGEROUS THING IN THIS FILE.
 *
 * A chain moves one way and a message key must never be used twice. What a
 * crash costs therefore depends on which side of the use the save happened,
 * and the safe order is OPPOSITE for the two directions:
 *
 *   SEND:    save the advanced chain BEFORE sealing anything under the key.
 *            Crash after saving and before sending: a key is skipped, the
 *            peer fast-forwards, nothing is lost. Crash after sending and
 *            before saving: the same key is derived again and used for a
 *            SECOND message -- key and nonce reuse, which is the failure the
 *            whole AEAD rests on not happening.
 *
 *   RECEIVE: save the advanced chain AFTER opening the message. Crash after
 *            saving and before opening: that message can never be opened,
 *            because the chain has passed it. Crash after opening and before
 *            saving: the same key is derived again for a message already
 *            handled, which the replay window refuses.
 *
 * So: SEND SAVES EARLY, RECEIVE SAVES LATE. Both errors are silent in the
 * moment. The send one is a compromise; the receive one is a lost message.
 *
 * `fzn_persist_chain_slot` names the direction so a caller cannot hold one
 * and mean the other, which is the same reason `fzn_session_chains` returns
 * two buffers rather than one and a flag.
 */

#define FZN_PERSIST_VERSION 1u

/* Longest blob any pack function BELOW produces, so a caller can size one
 * buffer and stop thinking about it. Asserted against each in persist.c.
 *
 * IT DOES NOT COVER `FZN_PERSIST_NODE_PEER`, which is the one variable-length
 * slot and is bounded by `FZN_NODE_PEER_BLOB_MAX` in `node/peer_persist.h`.
 * A node peer carries up to FZN_CHAIN_MAX_HOPS signed hops, so folding it in
 * would take this from 96 bytes to about 1.5 KB -- and a host that persists
 * a trust anchor and a prekey and serves no remote peers would carry that
 * buffer for nothing. sec 313 asked whether this library fits an ESP8266,
 * which is why 96 against 1.5 KB is a real difference rather than a tidy
 * one. A caller that serves remote peers sizes for both; one that does not
 * is unaffected. */
#define FZN_PERSIST_MAX 96u


typedef enum fzn_persist_slot {
	/* Whole-host, no subject. */
	FZN_PERSIST_TRUST = 1u,
	FZN_PERSIST_OWN_PREKEY = 2u,
	/* Per peer, keyed by that peer's identity. */
	FZN_PERSIST_PEER = 3u,
	FZN_PERSIST_SEND_CHAIN = 4u,
	FZN_PERSIST_RECV_CHAIN = 5u,
	/* Per remote peer the NODE serves, keyed by that peer's identity.
	 * `node/peer_persist.h` packs it; see the inventory above for why the
	 * functions are not in this file. */
	FZN_PERSIST_NODE_PEER = 6u,
	/* Whole-host, no subject: the seed this host's signing key derives
	 * from. `node/identity.h` loads or generates it. sec 375. */
	FZN_PERSIST_OWN_IDENTITY = 7u,
	/* Per node this host is paired TO, keyed by that node's root.
	 * `node/pair.h` packs it. sec 377. */
	FZN_PERSIST_PAIRED_NODE = 8u,
	/* Per grantee, the latest revocation THIS node issued for it.
	 * `node/revoke.h` packs it. sec 380. The file backend names slots in
	 * variable-width decimal up to FZN_PERSIST_FILE_SLOT_MAX, so slot 10
	 * is `10-...` beside every existing name unchanged (sec 382). */
	FZN_PERSIST_ISSUED_REVOCATION = 9u,
	/* 10 IS RETIRED, sec 509, and not to be reused: it held a revocation
	 * a member pulled from its root with `get revocation` (sec 384). A
	 * root's vote arrives in the journal like any other and lands in 11. */
	/* Per (issuer, capability, grantee), keyed by a hash of the three: a
	 * vote this node LEARNED from any peer, with the chain that entitles
	 * its issuer. `node/revoke.h` keeps it. sec 399. */
	FZN_PERSIST_VOTE = 11u,
	/* 12 IS RETIRED, sec 509, and not to be reused: it held the root
	 * log's entries (sec 407). A key's acts are its journal stream now. */
	/* Per record id: a root-add, a root-remove or a root's setting of k
	 * (sec 418) this node holds. `node/roots.h` keeps it. sec 407. */
	FZN_PERSIST_ROOT_CHANGE = 13u,
	/* Whole-host, no subject: the seed of the root key this node holds
	 * beside its identity, if any. `node/roots.h` keeps it. sec 409. */
	FZN_PERSIST_OWN_ROOT = 14u,
	/* Per record id: an admin's confirmation of another's admin grant,
	 * with the confirmer's admin chain. `node/revoke.h` keeps it. sec 415. */
	FZN_PERSIST_ADMIN_CONFIRM = 15u,
	/* Whole-host, no subject: this node's own admin chain, from a root to
	 * its identity for the admin capability. `node/revoke.h` keeps it.
	 * sec 416. */
	FZN_PERSIST_OWN_ADMIN = 16u,
	/* Per claim key: one writer's latest signed record about one note,
	 * the key derived from (note id, writer) by `notes/store.h`, which
	 * keeps it. sec 425. */
	FZN_PERSIST_NOTE = 17u,
	/* 18 IS RETIRED, sec 517, and not to be reused: it held the last
	 * sequence this host signed a note record at (sec 425). A host's note
	 * records are its journal stream 0 now, which numbers them. */
	/* Per note id: a purge awaiting consensus -- the hosts pinned to sign
	 * it off and which have. `notes/purge.h` keeps it. sec 427. */
	FZN_PERSIST_NOTE_PURGE = 19u,
	/* Per node key: a node that pulls notes from this one, and so holds
	 * copies a purge must ask about. `notes/sync.h` keeps it. sec 433. */
	FZN_PERSIST_NOTE_PARTNER = 20u,
	/* Per key: a contact, a key outside the estate this node knows by a
	 * name. `contact/contact.h` keeps it. sec 435. */
	FZN_PERSIST_CONTACT = 21u,
	/* Per share key: a subtree of notes shared with a contact -- what the
	 * node checks a contact's capability against. `notes/share.h` keeps
	 * it. sec 436. */
	FZN_PERSIST_NOTE_SHARE = 22u,
	/* Per row: a note a contact shared with this node, filed in that
	 * sharer's tree. `notes/received.h` keeps it. sec 437. */
	FZN_PERSIST_SHARED_NOTE = 23u,
	/* Per sharer: a share this node accepted, and the address its
	 * sharer's node is pulled from. `node/received.h` keeps it. sec 437. */
	FZN_PERSIST_RECEIVED_SHARE = 24u,
	/* 25 IS RETIRED, sec 626, and not to be reused: it held a group of
	 * contacts (sec 471), a local list a grant could name. A group is its
	 * signed log now, in 52 and 53, and its local name in 54. */
	/* Per rule: a retention rule set while the node runs, filed under a
	 * hash of its canonical text. `log/rules.h` keeps it. sec 475. */
	FZN_PERSIST_LOG_RULE = 26u,
	/* Per record: an estate retention rule an ADMIN set, with the admin
	 * chain that entitles it. `node/roots.h` keeps it. sec 479. */
	FZN_PERSIST_ADMIN_RETENTION = 27u,
	/* Per record id: a roster record about a contact -- an add or a
	 * removal, signed by an estate member -- with its writer's chain.
	 * `node/roster.h` keeps it. sec 489. */
	FZN_PERSIST_ROSTER = 28u,
	/* Per row: a file shared -- its root and a contact's key, a group's
	 * id, or every contact. `node/files.h` keeps it. sec 493. */
	FZN_PERSIST_FILE_SHARE = 29u,
	/* Per record id: a succession -- one key succeeded by another -- with
	 * its issuer's admin chain. `node/succession.h` keeps it. sec 499. */
	FZN_PERSIST_SUCCESSION = 30u,
	/* Per note id: the note was purged, and a record of it is never filed
	 * again, from the journal or from anybody. `notes/purge.h` keeps it.
	 * sec 518. */
	FZN_PERSIST_NOTE_PURGED = 31u,
	/* Per note id: the key the note's content keys are wrapped under, kept
	 * here and never in the journal, so a purge can destroy it. sec 520. */
	FZN_PERSIST_NOTE_WRAP = 32u,
	/* Per hash: the bytes an operation-journal entry saved, as they were
	 * written to another slot, kept so the state can be replayed; erased
	 * when that row is removed. `node/opjournal.h` keeps it. sec 523. */
	FZN_PERSIST_OP_BYTES = 33u,
	/* Per (contact, month, device), keyed by a hash of the three: the key
	 * one device's lines in a conversation that month are sealed under,
	 * kept here and
	 * never in the journal, so a trimming rule can destroy it.
	 * `messages/messages.h` keeps it. sec 526. */
	FZN_PERSIST_CONVERSATION_KEY = 34u,
	/* Per line, keyed by a hash of its contact, direction and id: its
	 * latest mark, rebuilt from the journal when lost. NOT CORE: it is
	 * derived. `messages/messages.h` keeps it. sec 526. */
	FZN_PERSIST_MESSAGE_STATE = 35u,
	/* Keyed by hashes of what each row is: each conversation's index of
	 * lines, its read position, and how far each device's stream was taken
	 * in. NOT CORE: it is derived, and `fzn_messages_reindex` rebuilds it
	 * from the journal. `messages/messages.h` keeps it. sec 528. */
	FZN_PERSIST_MESSAGE_INDEX = 36u,
	/* Per line its index names, keyed by a hash of the writing device and
	 * the last part's sequence: the line as the store keeps it, opened once
	 * its key has been here (sec 539), so it outlives the journal's window.
	 * NOT DERIVED once the journal is cut. `messages/messages.h` keeps it.
	 * sec 536. */
	FZN_PERSIST_MESSAGE_LINE = 37u,
	/* Per (cell, rank), keyed by a hash of the two: the setting that stands
	 * for that cell at that rank, as its setter signed it. CORE: the
	 * estate's configuration, its permissions and rules among it.
	 * `node/settings.h` keeps it. sec 540. */
	FZN_PERSIST_SETTING = 38u,
	/* Per hop, keyed by a hash of its bytes: a grant the journal carried,
	 * as its grantor signed it, so a chain is rebuilt without replaying a
	 * journal that may be cut. CORE: grants are authority. `node/apply.h`
	 * keeps it. sec 545. */
	FZN_PERSIST_GRANT = 39u,
	/* Per (key, chunk of 16 sequences), keyed by a hash of the two: each
	 * estate act's id, predecessor and subject, kept when its record is cut
	 * from the journal, so whether an act stands under a cut is still
	 * answered. CORE: it decides which acts count. `node/journal.h` keeps
	 * it. sec 546. */
	FZN_PERSIST_JOURNAL_SPINE = 40u,
	/* Per (key, stream), keyed by a hash of the two: the first sequence the
	 * journal still holds and the id of the record before it, so a stream
	 * cut below is followed from there, its chain still checked. CORE: it
	 * decides where a stream's history starts. `node/journal.h` keeps it.
	 * sec 547. */
	FZN_PERSIST_JOURNAL_BASE = 41u,
	/* Per (kind, subject, month), keyed by a hash of the three: how many
	 * items of an append-only kind a node holds there, and their ids' sum,
	 * so a peer's bucket is compared without listing it. `node/buckets.h`
	 * keeps it. sec 564. */
	FZN_PERSIST_BUCKET = 42u,
	/* Per (kind, subject, month), keyed by a hash: a bucket's ids in chunks,
	 * and the mark of a bucket this node's rules let go. sec 564. */
	FZN_PERSIST_BUCKET_IDS = 43u,
	/* Per (kind, item), keyed by a hash of the two: the item as its writer
	 * signed it -- for a message line, its records, kept beside its opened
	 * row so it can be handed on (sec 564). */
	FZN_PERSIST_BUCKET_ITEM = 44u,
	/* Per host, keyed by its key: the newest prekey record a sibling in
	 * this node's estate carried in its stream, as it signed it, so this
	 * node can pair it. CORE: it decides whom this node pairs.
	 * `node/siblings.h` keeps it. sec 579. */
	FZN_PERSIST_SIBLING_PREKEY = 45u,
	/* Per version, keyed by a hash of its record: a note record a newer
	 * one by the same writer superseded, as it was signed, kept as the
	 * note's history under the retention rules. `notes/store.h` keeps it.
	 * sec 581. */
	FZN_PERSIST_NOTE_HISTORY = 46u,
	/* Per host, keyed by its key: when this node last heard from it, so a
	 * keeper of a piece gone silent is told from one heard a moment ago
	 * across restarts. `node/heard.h` keeps it. sec 601. */
	FZN_PERSIST_HOST_HEARD = 47u,
	/* Per user, keyed by the user's root: that user's routing manifest,
	 * the newest verified, as signed -- this estate's own and each
	 * contact's. `node/routing.h` keeps it. sec 611. */
	FZN_PERSIST_ROUTING = 48u,
	/* Per device, keyed by its key: a contact's device -- its prekey
	 * record, its owner's chain to it, and where it is reached -- so this
	 * node pairs it or delivers to it. CORE: it decides whom this node
	 * pairs. `node/contact_devices.h` keeps it. sec 614. */
	FZN_PERSIST_CONTACT_DEVICE = 49u,
	/* Per asker, keyed by its user's root: a contact request a stranger
	 * sent this user, waiting to be approved or rejected. Not core: lost,
	 * the asker asks again. `node/contact_request.h` keeps it. sec 619. */
	FZN_PERSIST_CONTACT_REQUEST = 50u,
	/* Per user asked, keyed by its root: a contact request this user sent,
	 * and the card it was sent on, sent again until it is answered. Not
	 * core: lost, it is asked again. `node/contact_request.h`. sec 619. */
	FZN_PERSIST_CONTACT_ASKED = 51u,
	/* Per act, keyed by the hash of its group's id and its place: one act
	 * of a group's log. CORE: a log rolled back is a removed member
	 * readmitted. `node/group_log.h` keeps it. sec 626. */
	FZN_PERSIST_GROUP_ACT = 52u,
	/* Per group, keyed by its id: the group its log says -- members,
	 * admins, settings, epoch -- so it is read without a replay. CORE, for
	 * the log's reason. `node/group_log.h`. sec 626. */
	FZN_PERSIST_GROUP = 53u,
	/* Per group, keyed by its id: this host's name for it, `@NAME` in a
	 * grant. A name is presentation (sec 516), never in the log. Not
	 * core: lost, the group is still there, named by its id. sec 626. */
	FZN_PERSIST_GROUP_LABEL = 54u,
	/* Per (group, epoch), keyed by a hash of the two: the epoch's secret,
	 * opened from a box sealed to this host. CORE: lost, the lines of that
	 * epoch cannot be read here again. `node/groups.h`. sec 627. */
	FZN_PERSIST_GROUP_EPOCH = 55u,
	/* Per (group, host, place): one line of a group, sealed as it travelled.
	 * Not core: lost, it is fetched again from a member's host.
	 * `node/group_lines.h`. sec 629. */
	FZN_PERSIST_GROUP_LINE = 56u,
	/* Per (group, host): how far that host's lines are held and filed
	 * here. Not core, for the line's reason. sec 629. */
	FZN_PERSIST_GROUP_LINE_HEAD = 57u,
	/* Per (group, filed id): the member who wrote that line. Not core. sec
	 * 629. And per an id a line is not filed under, the one it is, sec 2186. */
	FZN_PERSIST_GROUP_LINE_SENDER = 58u,
	/* Per (stream, host, place in its ring): one record of an app stream,
	 * its renditions. Not core: a stream is telemetry, and lost is lost.
	 * `node/streams.h`. sec 632. */
	FZN_PERSIST_STREAM_RECORD = 59u,
	/* Per (stream, host): its last record held. Not core. sec 632. */
	FZN_PERSIST_STREAM_HEAD = 60u,
	/* Per (stream, grantee): the level a contact or group is granted.
	 * CORE: a grant rolled back is a reader readmitted. sec 632. */
	FZN_PERSIST_STREAM_GRANT = 61u,
	/* Per root: a file's reference -- root, content key, length -- kept
	 * so this estate's hosts can open the files they have. CORE: lost, the
	 * file cannot be opened here. `node/file_refs.h`. sec 634. */
	FZN_PERSIST_FILE_REF = 62u,
	/* Per root: where the root this device joined through is reached, as
	 * `HOST PORT` -- kept by `add join` so a start with no `--root-at`
	 * pulls from it. CORE: lost, the device reaches its estate only once
	 * told again. sec 638. */
	FZN_PERSIST_ROOT_AT = 63u,
	/* Per (issuer, grantee), keyed by a hash of the two and the
	 * capability: a contact's root's revocation or withdrawal of one of
	 * its devices, as signed, so a restart still drops the device. CORE: a
	 * record lost is a revoked device paired again. `node/contact_devices.h`
	 * keeps it. sec 776. */
	FZN_PERSIST_CONTACT_REVOCATION = 64u,
	/* Per (owner, item), keyed by a hash of the two: a record of a
	 * contact's estate -- a root change or quorum setting, a vote with its
	 * signer's chain, an admin's confirmation -- and per owner the k its
	 * host holds, so its devices are judged as its estate judges them.
	 * CORE: a record lost is a revoked device paired again.
	 * `node/contact_devices.h` keeps it. sec 781. */
	FZN_PERSIST_CONTACT_ESTATE = 65u,
	/* Per (file, kind, id): what holds a file -- an attachment by the line
	 * that sent it, or LEGACY for one held before the record began -- and
	 * per file the count, so a rule lets a file go only when nothing else
	 * holds it. Not core: a hold lost errs toward keeping.
	 * `node/file_holds.h` keeps it. sec 795. */
	FZN_PERSIST_FILE_HOLD = 66u,
	/* Per conversation: the files its lines sent, by month, as an index a
	 * trim of attachments walks. Bulk. `node/attachments.h` keeps it. sec
	 * 795. */
	FZN_PERSIST_ATTACHMENT = 67u,
	/* Per root: a contact request this user refused -- its nonce and
	 * expiry -- so the same request sent again is not shown again. The
	 * user's own acts, one a root. `node/contact_request.h` keeps it. sec
	 * 858. */
	FZN_PERSIST_CONTACT_REFUSED = 68u,
	/* Per staged change: its stage object as it came -- a setting's revert,
	 * a token and a deadline -- held until its confirm, or applied at the
	 * deadline. `node/stage.h` keeps it. sec 873. */
	FZN_PERSIST_STAGE = 69u,
	/* Per (group, member's host): what it last said it holds of this host's
	 * lines. Not core: its next ask says so again. `node/group_lines.h`.
	 * sec 911. */
	FZN_PERSIST_GROUP_LINE_WATER = 70u,
	/* Per act, keyed by its hash: an act of this host's a fork dropped, as
	 * the log handed it, until it is made again on the kept head -- so a
	 * restart between the two does not lose what the user did.
	 * `node/groups.h` keeps it. sec 951. */
	FZN_PERSIST_GROUP_LOST = 71u,
	/* Per host, keyed by its key: a sibling this host has unlinked, and
	 * when -- sent nothing, paired to no more, named to nobody, until it is
	 * linked again. A heard row's layout, the time being the unlink's.
	 * CORE: lost, the host is paired again and sent to. `node/siblings.h`
	 * keeps it. sec 1595. */
	FZN_PERSIST_HOST_UNLINKED = 72u,
	/* Per place, keyed by its hash: what a person typed there and has not
	 * sent. Not core: lost, it is typed again. `node/drafts.h` keeps it.
	 * sec 1760. */
	FZN_PERSIST_DRAFT = 73u,
	/* Per key, keyed by it: one the person at this host marked lost or
	 * stolen, when, and the last of its acts still counted. CORE: lost, a
	 * thief's device is let back in and its acts count again.
	 * `node/roots.h` keeps it. sec 1831. */
	FZN_PERSIST_LOST = 74u,
	/* This host's door's box secret, 32 bytes, NULL its subject: what the code
	 * given to visitors names, drawn anew when the owner wants the old codes to
	 * say nothing. CORE, as a secret is. sec 1844. */
	FZN_PERSIST_DOOR = 75u,
	/* A machine somebody here logged in at and may again, its code and no
	 * password. STORE: lost, the code is asked for once more. `node/visited.h`
	 * keeps it. sec 1845. */
	FZN_PERSIST_VISITED = 76u,
	/* Per record id: one of the estate's trusted set, its signatures gathered,
	 * when it came and whether it is settled. CORE: without a removal the one
	 * removed is in charge again. `node/roots.h` keeps it. sec 1868. */
	FZN_PERSIST_TRUSTED = 77u,
	/* A device, one in charge or a rule as this host last saw it, and whether
	 * the person here has been told what changed of it. STORE: lost, what
	 * there is counts as known. `node/power.h` keeps it. sec 1874. */
	FZN_PERSIST_POWER = 78u,
	/* Per device, keyed by its key: a contact's device dropped here because
	 * their estate's records took it out, as it was kept -- so it is asked for
	 * those records still, and offered nothing, and kept again where the
	 * estate's own outcome puts it back. CORE: lost, a friend goes by a
	 * thief's word for good. `node/contact_devices.h` keeps it. sec 2032. */
	FZN_PERSIST_CONTACT_HEARD = 79u,
	/* Per line a contact delivered and this host filed, keyed by a hash of the
	 * conversation and the line's id: which device of theirs delivered it and
	 * when, so that once their estate takes that device out its lines can be
	 * told back to them as sent from it (`*.told` rows say how far). STORE:
	 * lost, a device taken out is not told of what it sent here. Kept by
	 * fuzznetd (`node/daemon.c`). sec 2043. */
	FZN_PERSIST_LINE_FROM = 80u,
	/* Per rule, keyed by its id (`node/rule_load.h`) and 24 zero bytes: the
	 * load it made here, by the hour for a day and in total. TRACE: lost, a
	 * rule's load is counted afresh. Kept by fuzznetd. sec 2068. */
	FZN_PERSIST_RULE_LOAD = 81u,
	/* A queued purge's pinned hosts, in pieces of 16 under a hash of the
	 * note's id and the piece's number, beside its head in NOTE_PURGE.
	 * `notes/purge.c` keeps it. sec 2088. */
	FZN_PERSIST_NOTE_PURGE_HOSTS = 82u,
	/* Keyed by a hash of what each is: each conversation's clears that stand,
	 * how far its lines past their time are let go and what each side said of that
	 * (sec 2160), and what is still to be done about a line or a conversation let go. STORE:
	 * lost, a line let go here may be given back by a host that has not heard.
	 * `messages/messages.h` keeps it. sec 2158. */
	FZN_PERSIST_MESSAGE_LETGO = 83u,
	/* Per device of this user's, keyed by its key: one this host rings for no
	 * more, having been ended by hand or barred (`node/ring.h`). STORE: lost, it
	 * may make this device ring again. Kept by fuzznetd. sec 2194. */
	FZN_PERSIST_RING_REFUSED = 84u,
	/* Keyed by a hash of what they are, whose and which: the words of each line
	 * this user keeps, apart from its conversation, and the list of those rows.
	 * STORE: this host's copy; another of the user's has its own.
	 * `messages/messages.h` keeps it. sec 2185. */
	FZN_PERSIST_MESSAGE_SLIP = 85u,
	/* Keyed by a hash of whose list, which, and the item's words: what this user
	 * ticked or added in a list another shares, until the sharer has it. STORE:
	 * lost, it was never done. `node/notes.c` keeps it. sec 2195. */
	FZN_PERSIST_NOTE_ASKED = 86u,
	/* Per host of this user's estate, keyed by its key: where it was last heard,
	 * the last way it is asked at once this daemon is started again or restored
	 * elsewhere. STORE: lost, it is met when it says hello here.
	 * `node/last_way.h` keeps it. sec 2218. */
	FZN_PERSIST_LAST_WAY = 87u,
	/* Per record, keyed by its hash: a revocation or withdrawal of a triple that has
	 * had more than one, beside the one in force in ISSUED_REVOCATION or VOTE, packed as
	 * a vote is. CORE: lost, what a root said before the line it was taken out at is lost
	 * with it. A build of before reads those two as it did. `node/revoke.h` keeps it. sec
	 * 2220. */
	FZN_PERSIST_VOTE_KEPT = 88u,
	/* Per contact, keyed by their root key, and this person's own under zeros:
	 * the picture they chose, or that they have none. STORE: lost, it is asked
	 * for again. `node/person_picture.h` keeps it. sec 2225. */
	FZN_PERSIST_PERSON_PICTURE = 89u,
	/* Per group, keyed by its id: the picture its log names, laid out as a
	 * person's is. STORE: lost, it is asked for again. sec 2265. */
	FZN_PERSIST_GROUP_PICTURE = 90u,
	/* Per person in a group with this user, keyed by their root key, and this
	 * user's own: the name they give themselves, signed by a host of theirs.
	 * STORE: lost, it is asked for again. `node/person_name.h` keeps it. sec 2267. */
	FZN_PERSIST_PERSON_NAME = 91u,
	/* Per group this user lets people into by a code made here, keyed by the
	 * group's id: the code's secret, its end, and how many came by it. Lost, the
	 * code lets nobody in. `node/group_code.h` keeps it. sec 2270. */
	FZN_PERSIST_GROUP_CODE = 92u,
	/* Per group this user asked to join by a code, keyed by its id: the code and
	 * how the asking stands. Lost, it is asked again by hand. sec 2270. */
	FZN_PERSIST_GROUP_JOIN = 93u,
	/* Per person this user asked to be a contact through one who introduced them,
	 * and per one whose request a contact brought, keyed by their root key or its
	 * complement. Lost, the one is asked again by hand, and the other is shown
	 * without who brought it. `node/contact_meet.h` keeps it. sec 2284. */
	FZN_PERSIST_CONTACT_MEET = 94u,
} fzn_persist_slot_t;

/* ONE PAST THE HIGHEST SLOT, for a caller that walks every slot: the
 * operation journal's snapshot (sec 524) lists each in turn. A slot added
 * above moves it, and persist_test holds it to the highest slot its core
 * and store lists name. */
#define FZN_PERSIST_SLOT_END 95u

/* WHAT GOES FIRST WHEN THINGS GET HAIRY, sec 917: every kind of data a host
 * holds has a rank, and traffic has the same ones (`node/pressure.h`). Lowest
 * goes first; `fzn_persist_slot_rank` says which a slot is, and a slot nobody
 * ranked counts as the highest, so forgetting costs memory and not safety. */
typedef enum fzn_rank {
	FZN_RANK_TRACE = 0,   /* what was seen: hints, telemetry. Lost is lost */
	FZN_RANK_REFETCH = 1, /* a copy: any peer has it, or it is an old version */
	FZN_RANK_USER = 2,    /* what a person or a program wrote */
	FZN_RANK_CONTROL = 3, /* how the host is reached and told what to do */
	FZN_RANK_IDENTITY = 4 /* who it is, and what keeps an attacker out */
} fzn_rank_t;

fzn_rank_t fzn_persist_slot_rank(fzn_persist_slot_t slot);

typedef enum fzn_persist_err {
	FZN_PERSIST_OK = 0,
	FZN_PERSIST_ERR_MALFORMED,
	/* The stored bytes are not this shape or not this version. A peer
	 * cannot reach these bytes, so this is a corrupt or foreign file
	 * rather than an attack -- but it is refused rather than repaired,
	 * because a half-read anchor is worse than none. */
	FZN_PERSIST_ERR_SHAPE,
	/* The backend refused or was absent. */
	FZN_PERSIST_ERR_BACKEND,
	/* Nothing stored under that slot. An ordinary state on first run, and
	 * its own code so a caller can tell it from a backend failure --
	 * which is the distinction that decides whether to mint a fresh
	 * prekey or to stop and shout. */
	FZN_PERSIST_ERR_ABSENT,
	/* The caller's room is smaller than what is stored: the count it would
	 * need is given beside, and nothing was dropped to fit. sec 704. */
	FZN_PERSIST_ERR_ROOM,
} fzn_persist_err_t;

/* The head every blob here carries: a version byte and a tag byte.
 *
 * PUBLIC SO A SECOND MODULE CAN WRITE ONE. `node/peer_persist.c` packs a type
 * this header cannot see -- `fzn_node_peer_t` lives behind `wire/seal.h`,
 * the one module that depends on generated code, and pulling that in here
 * would cost persist the independence its own opening paragraph claims. So
 * the head is stated once and shared, rather than a second module deriving
 * the same two bytes and drifting. */
#define FZN_PERSIST_HEAD_LEN 2u
#define FZN_PERSIST_BLOB_NODE_PEER 5u
#define FZN_PERSIST_BLOB_PAIRING 7u
#define FZN_PERSIST_BLOB_REVOCATION 8u
#define FZN_PERSIST_BLOB_VOTE 9u
/* 10 is retired with the root log's entries, sec 509, and not reused. */
#define FZN_PERSIST_BLOB_ROOT_ADD 11u
#define FZN_PERSIST_BLOB_ROOT_REMOVE 12u
#define FZN_PERSIST_BLOB_OWN_ROOT 13u
#define FZN_PERSIST_BLOB_ADMIN_CONFIRM 14u
#define FZN_PERSIST_BLOB_OWN_ADMIN 15u
#define FZN_PERSIST_BLOB_QUORUM_SET 16u
#define FZN_PERSIST_BLOB_NOTE 17u
/* 18 is retired with the notes' counter, sec 517, and not reused. */
#define FZN_PERSIST_BLOB_NOTE_PURGE 19u
#define FZN_PERSIST_BLOB_NOTE_PARTNER 20u
#define FZN_PERSIST_BLOB_CONTACT 21u
#define FZN_PERSIST_BLOB_NOTE_SHARE 22u
#define FZN_PERSIST_BLOB_SHARED_NOTE 23u
#define FZN_PERSIST_BLOB_RECEIVED_SHARE 24u
/* 25 is retired with the groups of contacts, sec 626, and not reused. */
#define FZN_PERSIST_BLOB_LOG_RULE 26u
/* A root's setting of one estate retention rule, in slot 13 beside the root
 * changes and the settings of k. `node/roots.c` keeps it. sec 476. */
#define FZN_PERSIST_BLOB_RETENTION_SET 27u
#define FZN_PERSIST_BLOB_ADMIN_RETENTION 28u
/* A roster record and its writer's chain, in slot 28. `node/roster.c`
 * keeps it. sec 489. */
#define FZN_PERSIST_BLOB_ROSTER 29u
/* A file's share row, in slot 29. `node/files.c` keeps it. sec 493. */
#define FZN_PERSIST_BLOB_FILE_SHARE 30u
/* A succession and its issuer's chain, in slot 30. `node/succession.c`
 * keeps it. sec 499. */
#define FZN_PERSIST_BLOB_SUCCESSION 31u
/* A note's purge mark, in slot 31: a version byte, the mark being the row.
 * `notes/purge.c` keeps it. sec 518. */
#define FZN_PERSIST_BLOB_NOTE_PURGED 32u
/* A note's wrap key, in slot 32: 32 bytes. `notes/store.c` keeps it.
 * sec 520. */
#define FZN_PERSIST_BLOB_NOTE_WRAP 33u
/* A purge's head and a piece of its hosts, in slots 19 and 81, sec 2088:
 * the purge grown to the estate. `notes/purge.c` keeps them; 19 above still
 * reads. */
#define FZN_PERSIST_BLOB_NOTE_PURGE_HEAD 34u
#define FZN_PERSIST_BLOB_NOTE_PURGE_HOSTS 35u
/* Whose list and then the request to its sharer, each as `node/notes_local.situ` lays it
 * out: what waits to be ticked or added in a list another shares, sec 2195. */
#define FZN_PERSIST_BLOB_NOTE_ASKED 36u

/* Write a blob head, or refuse when `cap` cannot hold head and body. */
fzn_persist_err_t fzn_persist_head_write(uint8_t *out, size_t cap, size_t body,
                                          uint8_t tag);

/* Check one, EXACTLY: `len` must be head plus body and no more. A trailing
 * byte is a second encoding of one blob, and this module refuses one for the
 * reason every decoder here does -- "ignore what you do not understand" is
 * how one format becomes several. */
fzn_persist_err_t fzn_persist_head_check(const uint8_t *bytes, size_t len,
                                          size_t body, uint8_t tag);

const char *fzn_persist_err_str(fzn_persist_err_t err);

/*
 * The backend seam.
 *
 * KEYED BY (slot, subject) RATHER THAN BY A STRING, so this module neither
 * formats nor parses names and a backend cannot be handed a path. A
 * filesystem backend derives a filename; a key-value backend concatenates;
 * an embedded backend indexes a table. `subject` is NULL for the two
 * whole-host slots.
 *
 * `load` reports the length through `*len` and must not write past `cap`.
 * Returning zero means absent OR failed, and the two are distinguished by
 * the backend setting `*len` only on success -- which is why `load` takes a
 * length pointer rather than returning one.
 *
 * EXCEPT TO SAY THAT IT FAILED, sec 2261: a backend that can tell sets `*len` to
 * FZN_PERSIST_LOAD_FAILED as it returns zero. Whoever is about to write a row anew because
 * there is none looks at it: with no file to be had for a moment, what stood there would be
 * written over with nothing of it. One that cannot tell leaves `*len` alone, as before.
 */
#define FZN_PERSIST_LOAD_FAILED SIZE_MAX
typedef struct fzn_persist_ops {
	int (*load)(void *ctx, fzn_persist_slot_t slot, const uint8_t *subject, uint8_t *out,
	            size_t cap, size_t *len);
	int (*save)(void *ctx, fzn_persist_slot_t slot, const uint8_t *subject,
	            const uint8_t *bytes, size_t len);
	/* WHICH SUBJECTS THIS BACKEND HOLDS FOR `slot`, written into `out` as
	 * `*count` subjects of FZN_PUBKEY_LEN bytes each, capped at `max`.
	 * Returns 1 on success and 0 on failure.
	 *
	 * OPTIONAL, AND NULL IS AN HONEST ANSWER. `load` and `save` need a
	 * subject the caller already has; a node starting up has none -- it is
	 * asking WHICH peers it was told about, and until this existed the
	 * answer could only come from somewhere outside this library. A
	 * backend that cannot enumerate (a keystore addressed only by name, an
	 * enclave) leaves it NULL, and a caller that needs it reports that
	 * rather than guessing.
	 *
	 * TRUNCATION IS A FAILURE, not a short answer. A backend holding more
	 * than `max` returns 0: a caller that took the first `max` would
	 * silently serve some of its peers, which is worse than serving none
	 * because nothing anywhere says which are missing. */
	int (*list)(void *ctx, fzn_persist_slot_t slot, uint8_t *out, size_t max,
	            size_t *count);
	/* FORGET WHAT `save` STORED under (slot, subject). Returns 1 when it is
	 * gone afterwards -- INCLUDING when it was never there, because the
	 * caller's question is "is it gone", and a second removal answering
	 * failure would make a retry after a lost reply look like a fault --
	 * and 0 when the backend could not remove it.
	 *
	 * OPTIONAL, like `list`, and NULL is an honest "this backend cannot
	 * forget" -- an append-only log, a write-once keystore. A caller that
	 * needs removal reports its absence rather than working round it.
	 *
	 * Added so a node can un-pair a device (sec 379). Until then nothing in
	 * this library could forget anything it had stored, so a device once
	 * paired was served until somebody deleted a file by hand and restarted
	 * the node. */
	int (*remove)(void *ctx, fzn_persist_slot_t slot, const uint8_t *subject);
	void *ctx;
	/* EVERY SUBJECT `slot` HOLDS, handed to `fn` one at a time, with no
	 * buffer and so no count it could run past, sec 704: `list` refuses a
	 * slot holding more than its caller's room, rightly, and a caller's
	 * room is a fixed number somebody chose. `fn` answers 1 to go on and
	 * 0 to stop; it must not save to or remove from `slot` while walking
	 * it. Returns 1 when the walk ended -- whole, or where `fn` stopped
	 * it -- and 0 when the backend could not walk.
	 *
	 * OPTIONAL, and AFTER `ctx` so a backend initialised in order before
	 * it existed is unchanged: `fzn_persist_each` falls back to `list`
	 * for one that leaves it NULL. A caller filling this struct field by
	 * field must zero it first, or set this too: left as whatever the
	 * stack held, it is called. */
	int (*each)(void *ctx, fzn_persist_slot_t slot,
	            int (*fn)(void *arg, const uint8_t subject[FZN_PUBKEY_LEN]), void *arg);
	/* WHERE `slot` STANDS, sec 971: a number that moves whenever what the
	 * slot holds may have, by a save or remove through this backend or any
	 * beneath it, or by a hand in its files. A reader may keep what it made
	 * of the slot while the number stands. 0 is "cannot say": keep nothing.
	 *
	 * OPTIONAL, and AFTER `each` as that is after `ctx`: a backend that
	 * leaves it NULL is read whole each time, as before. The same warning:
	 * a struct filled field by field must be zeroed first. */
	uint64_t (*stamp)(void *ctx, fzn_persist_slot_t slot);
} fzn_persist_ops_t;

/* THE SUBJECTS OF A SLOT FOR A WALKER, sec 704: `fn` per subject, through
 * `ops->each`, or through `ops->list` into this module's room of
 * FZN_PERSIST_EACH_FALLBACK -- a backend without `each` keeps that limit,
 * and is told it by a failed walk, never a short one. As `each` answers;
 * 0 too for no `list` either, and for a walk begun inside another's
 * fallback, which shares its room. */
#define FZN_PERSIST_EACH_FALLBACK 4096u
int fzn_persist_each(const fzn_persist_ops_t *ops, fzn_persist_slot_t slot,
                     int (*fn)(void *arg, const uint8_t subject[FZN_PUBKEY_LEN]), void *arg);

/* ---- which slots are core, and a store that routes by it ------------- */

/*
 * WHETHER A SLOT HOLDS WHAT KEEPS AN ATTACKER OUT. project.md sec 389,
 * decision 7b, in the holder's words: "anything that is needed to avoid
 * putting us in the arms of an attacker needs to be in the core dir",
 * whatever its size. Everything else -- what costs availability when lost,
 * not safety -- may live elsewhere, somewhere bigger and less guarded.
 *
 * CORE, and what losing or rolling back each would buy an attacker:
 *
 *   TRUST                the anchor: lost, the next root offered is pinned
 *   OWN_PREKEY           this host's key-agreement secret
 *   PEER                 prekeys this host pinned: lost, the next contact
 *                        re-pins whatever key it is shown (sec 392 records
 *                        this one as a judgement, the holder's to overrule)
 *   SEND_/RECV_CHAIN     ratchet positions: rolled back, keys are reused
 *   OWN_IDENTITY         the signing seed
 *   ISSUED_REVOCATION    lost, a revoked device is admitted again
 *   VOTE                 lost, a revocation short of its quorum again
 *   ROOT_CHANGE          lost, a removed root counts again
 *   OWN_ROOT             the seed of a root key: the estate's authority
 *   ADMIN_CONFIRM        lost, an admin grant falls short of its k - 1
 *   OWN_ADMIN            lost, this node votes and confirms as nobody
 *
 * NOT CORE: NODE_PEER and PAIRED_NODE, the sessions a node serves and a
 * device holds. Lost, a device re-pairs; nothing is admitted that was not.
 *
 * NOT CORE EITHER: NOTE, NOTE_PURGE (with NOTE_PURGE_HOSTS, sec 2088) and
 * NOTE_PARTNER (secs 425, 427, 433).
 * A note is the user's data, signed, and a sibling holds the same records:
 * lost, it is fetched again, and rolled back, the signature still says who
 * wrote what. A lost purge leaves a trashed note held until it is emptied again,
 * and a lost partner one held by a node a purge forgot to ask: space and
 * convergence, not a door.
 *
 * NOT CORE: OP_BYTES (sec 523). The operation journal's kept bytes are a
 * record of states already written elsewhere; lost, the history is shorter,
 * and rolled back it holds bytes a later removal erased, which a removal of
 * that row erases again.
 *
 * NOT CORE: CONTACT (sec 435). A contact entry is a name for a key and
 * grants nothing; what a contact may do is the chains issued to it, revoked
 * as any chain is. Lost, a name is forgotten; rolled back, a removed name
 * returns, still granting nothing.
 *
 * CORE: NOTE_SHARE (sec 436), named rather than left to the default. A
 * share row is what a contact's capability is checked against, so a row
 * rolled back is a contact reading a subtree after it was unshared -- a
 * door, which is the holder's test for core.
 *
 * NOT CORE: SHARED_NOTE (sec 437). A copy of a note somebody else wrote
 * and signed, pulled from their node: lost, it is pulled again; rolled back,
 * an older copy is superseded on the next pull. Neither is a door.
 *
 * NOT CORE: RECEIVED_SHARE (sec 437). Lost, a share stops being pulled until
 * it is accepted again; rolled back, a share this node dropped is pulled
 * again, into the sharer's own tree.
 *
 * NOT CORE: LOG_RULE (sec 475). Lost, a rule stops applying and this
 * host's logs are kept longer; rolled back, a removed rule prunes again.
 * Retention decides how long a host keeps its own logs, not who reads them.
 *
 * NOT CORE: ADMIN_RETENTION (sec 479), as LOG_RULE is: it decides how long
 * logs stay, not who reads them. A root's retention records live in
 * ROOT_CHANGE, which is core for the root set's sake, not theirs.
 *
 * CORE: FILE_SHARE (sec 493), named rather than left to the default, as
 * NOTE_SHARE is: a row rolled back is a contact fetching a file after it
 * was unshared, or a private file served to every contact.
 *
 * CORE: SUCCESSION (sec 499), named rather than left to the default. One
 * rolled back moves a re-keyed device's references back to its revoked key:
 * a loss rather than a door, and the guarded place is where a loss costs
 * least to notice.
 *
 * CORE: ROSTER (sec 489), named rather than left to the default. A
 * removal rolled back is a removed contact served again -- a door.
 *
 * CORE: NOTE_WRAP (sec 520), named rather than left to the default. A wrap
 * key rolled back is one a purge destroyed come back, and with it every copy
 * of the note's content that escaped the purge readable again.
 *
 * CORE: NOTE_PURGED (sec 518), named rather than left to the default, for
 * the roster's reason. A note's records stay in its writers' journal
 * streams for good, so a mark rolled back is a purged note filed again from
 * history the next time the index is fed: a deletion undone.
 *
 * CORE: GROUP_ACT and GROUP (sec 626), by the default. Membership decides
 * which users a group share reaches, so a group rolled back re-admits a
 * member removed from it -- a door, as a share row is.
 *
 * A SLOT THIS DOES NOT NAME IS CORE. A slot added later without a decision
 * about it lands where losing it costs the least, which is the guarded
 * place. 1 for core, 0 otherwise. */
int fzn_persist_slot_is_core(fzn_persist_slot_t slot);

/* WHETHER A SLOT HOLDS ONE ROW FOR THE WHOLE HOST, under a NULL subject,
 * rather than one per subject. `list` cannot enumerate these, since they
 * have no subject to list, so a caller walking every row loads them
 * instead. 1 for whole-host, 0 otherwise.
 *
 * INLINE, because it is the slots' vocabulary rather than code: the
 * operation journal asks it, and linking persist.c for it would bring the
 * trust, prekey and ratchet packers into every binary that journals. */
static inline int fzn_persist_slot_whole_host(fzn_persist_slot_t slot)
{
	switch (slot) {
	case FZN_PERSIST_TRUST:
	case FZN_PERSIST_OWN_PREKEY:
	case FZN_PERSIST_OWN_IDENTITY:
	case FZN_PERSIST_OWN_ROOT:
	case FZN_PERSIST_OWN_ADMIN:
		return 1;
	default:
		return 0;
	}
}

/* TWO BACKENDS AS ONE: every call for a core slot goes to `core`, every
 * other to `store`. `fzn_persist_route_ops` fills `ops` with dispatchers over
 * the route, which must outlive them. `list` and `remove` answer 0 when the
 * backend a slot routes to lacks them, as a single backend lacking them would.
 * `store` may be the same ops as `core`, which is one directory holding both,
 * as before sec 392. */
typedef struct fzn_persist_route {
	const fzn_persist_ops_t *core;
	const fzn_persist_ops_t *store;
} fzn_persist_route_t;

void fzn_persist_route_ops(fzn_persist_route_t *route, fzn_persist_ops_t *ops);

/* ---- the format ------------------------------------------------------- */

/*
 * Pack and open, per type. The bytes are the library's format, versioned,
 * and no struct's memory layout ever reaches a backend.
 *
 * A SECRET IS PACKED IN THE CLEAR and this module does not encrypt it. What
 * protects a stored prekey secret is the backend -- file permissions, a
 * keystore, an enclave -- and pretending otherwise by encrypting under a key
 * that would have to be stored beside it is the kind of ritual
 * `constant_time.h` argues against. `persist/persist_file.c` says what it
 * does about permissions; a consumer wanting more supplies its own backend,
 * which is what the seam is for.
 */
fzn_persist_err_t fzn_persist_trust_pack(const fzn_trust_t *trust, uint8_t *out, size_t cap,
                                          size_t *len);
fzn_persist_err_t fzn_persist_trust_open(const uint8_t *bytes, size_t len, fzn_trust_t *out);

fzn_persist_err_t fzn_persist_secret_pack(const fzn_agree_secret_t *secret, uint8_t *out,
                                           size_t cap, size_t *len);

/*
 * The host's identity seed: FZN_SIGN_SEED_LEN bytes, stored as they are and
 * restored by `fzn_sign_seat_t` rather than here, so this format knows no
 * signature scheme and the seed is the one copy.
 *
 * AN ALL-ZERO SEED IS REFUSED BOTH WAYS. It derives a real key that anybody
 * can compute, so a host signing with it is signing for everyone -- and a
 * file of zeroes is far likelier a truncated or never-written one than a key
 * somebody chose. The comparison is constant-time, since the bytes are a
 * secret whatever they turn out to be.
 *
 * A refused open leaves `seed_out` as it found it, as `secret_open` does.
 */
fzn_persist_err_t fzn_persist_identity_pack(const uint8_t seed[FZN_SIGN_SEED_LEN], uint8_t *out,
                                             size_t cap, size_t *len);
fzn_persist_err_t fzn_persist_identity_open(const uint8_t *bytes, size_t len,
                                             uint8_t seed_out[FZN_SIGN_SEED_LEN]);

/*
 * A REFUSED OPEN LEAVES `out` AS IT FOUND IT, on every path -- a null
 * argument, a header this is not, and a binding that will not derive.
 *
 * Stated because it was not, and because the absence let the three refusals
 * drift apart: two preserved the caller's secret and the third cleared it
 * before calling `fzn_agree_secret_install`, which is the one function in
 * the pair that promises not to. agree.h has that promise and the cost of
 * breaking it -- a host that cannot decrypt its own queued traffic because a
 * key derivation failed -- and this is the same guarantee one layer out.
 *
 * WHAT IT LETS A CALLER DO is retry. A host restoring from a backup while
 * running, or making a second attempt after a first was refused, may pass a
 * LIVE secret here and still hold it afterwards if the restore does not
 * happen. Without this, the safe way to call it was to restore into a
 * scratch struct and copy on success, which is a discipline no signature
 * asked for and none of the other `_open` functions here need.
 *
 * On success `out` is written in full and the stored generation is restored
 * over the one installing would have derived -- see the note in persist.c
 * about why the generation is put back rather than left at zero.
 */
fzn_persist_err_t fzn_persist_secret_open(const uint8_t *bytes, size_t len,
                                           const fzn_agree_ops_t *agree,
                                           fzn_agree_secret_t *out);

fzn_persist_err_t fzn_persist_peer_pack(const fzn_prekey_peer_t *peer, uint8_t *out, size_t cap,
                                         size_t *len);
fzn_persist_err_t fzn_persist_peer_open(const uint8_t *bytes, size_t len,
                                         fzn_prekey_peer_t *out);

fzn_persist_err_t fzn_persist_chain_pack(const fzn_ratchet_chain_t *chain, uint8_t *out,
                                          size_t cap, size_t *len);
fzn_persist_err_t fzn_persist_chain_open(const uint8_t *bytes, size_t len,
                                          fzn_ratchet_chain_t *out);

#endif /* FZN_PERSIST_H */
