/* A node's notes, as verbs on its local socket. sec 431, phase 4 of the notes
 * move.
 *
 * `notes/` is the model -- store, view, author, purge, import -- and this is
 * the node holding one: its store over the node's own `persist/`, its author
 * signing as the node, and the verbs a client uses. fuzzypickles' widget spoke
 * its own control protocol to its daemon; sec 422 has fuzznet's widget speak
 * fuzznet's local grammar instead, and these are that grammar's notes words.
 *
 *     add note PARENT TITLE        a note under PARENT, titled; answers its id
 *     add folder PARENT TITLE      a folder
 *     set note ID title TEXT       rename
 *     set note ID text TEXT        replace the text
 *     set note ID file PATH        replace the text from a file
 *     set note ID parent PARENT    move
 *     set note ID FLAG             pin, unpin, trash, untrash, archive,
 *                                  unarchive
 *     list note PARENT [FROM]      children, a page at a time, each
 *                                  ID,TYPE,FLAGS,REACHABLE,CONTESTED,TITLE,
 *                                  LABELS; a note pending purge is left out,
 *                                  and one whose content is not here carries
 *                                  FZN_NODE_NOTES_LIST_PENDING. Titles and
 *                                  labels come from a cache by blob root
 *                                  (sec 522), each blob opened once
 *     get note ID                  one note's fields
 *     get note ID text [FROM]      its text, a page at a time
 *     get note ID file PATH        its whole text into a file
 *     remove note trash            empty the trash
 *     add share SUBTREE NAME       share SUBTREE with the contact NAME (sec 436)
 *     add share SUBTREE @GROUP [backfill 0|1]
 *                                  with a group; backfill says whether a
 *                                  member who joins later gets what it held
 *                                  before, the group's own setting by
 *                                  default (sec 655); said again, it sets it
 *     remove share SUBTREE NAME    stop
 *     list share [FROM]            what is shared, with whom: SUBTREE,NAME,
 *                                  and for a group SUBTREE,@GROUP,BACKFILL,
 *                                  1 or 0 as it stands (sec 655)
 *     list sharer [FROM]           whose shared trees this node holds,
 *                                  KEY,KIND,NAME: KIND contact, group (a
 *                                  member known by a group, NAME `@GROUP`)
 *                                  or gone, NAME `-` (sec 640)
 *     list sharer @GROUP [FROM]    the same, only the members of GROUP --
 *                                  a contact among them too (sec 837)
 *     list shared NAME PARENT [FROM]
 *                                  the tree the contact NAME -- or the key
 *                                  `list sharer` prints -- shared with this
 *                                  node (sec 437); `top` is the roots of what
 *                                  was shared, the notes whose parent this
 *                                  node does not hold
 *     get shared NAME ID ...       as `get note`, in that tree
 *
 *     remove text unused           remove every long text no note names,
 *                                  this node's own or a sharer's (sec 443);
 *                                  answers REMOVED KEPT
 *     add list PARENT TITLE        a checklist (sec 442)
 *     get note ID items [FROM]     its items, `FLAGS,TEXT`, a page at a time
 *     add item ID TEXT             an item at the end
 *     set note ID item N check     tick item N (from 0), or uncheck it
 *     set note ID item N text TEXT reword it
 *     remove item ID N             remove it
 *     add import PARENT [FROM] PATH
 *                                  a KNotes calendar, a Keep note or a
 *                                  Takeout directory into PARENT (sec 440),
 *                                  a file known by what it holds, a page of
 *                                  FZN_NODE_NOTES_IMPORT_BATCH notes from
 *                                  FROM (sec 991); answers IMPORTED ALREADY
 *                                  UNDATED REFUSED PENDING ATTACHED --
 *                                  imported with files left in the export
 *                                  (sec 985) -- UPDATED -- held items a
 *                                  later revision of their UID replaced
 *                                  (sec 1659) -- NEXT, the FROM to ask again
 *                                  with or 0 when done, and each refused
 *                                  note as REASON,TITLE:
 *                                  unparsed, too-long, failed or pending
 *                                  (sec 982); `unread,DAY` is none refused,
 *                                  but one held since DAY that cannot be
 *                                  read here, and may be one of those
 *                                  imported (sec 2440)
 *     list history ID [FROM]       its earlier versions, oldest first:
 *                                  `MS,WRITER,here|pending,TITLE` (sec 581)
 *     get history ID N [text [FROM] | items [FROM] | file PATH]
 *                                  the Nth of them, from 0, as `get note`
 *                                  answers (sec 583)
 *
 * PARENT is a note's id in hex, or `top` for the top level. A listing of
 * `top` is the top level as `notes/view.h` defines it: the root's children,
 * then every note the root cannot reach.
 *
 * ALL OF THEM NEED THE NODE'S OWN USER. Notes are a user's private data, and
 * the reads are as private as the writes; a path names a file the node opens
 * as itself.
 *
 * TEXT IN A REPLY IS ESCAPED, so a reply stays one line and an item one
 * field: a byte below 0x21, `%`, `,` and 0x7f become `%XX`. Other bytes pass,
 * UTF-8 included, so a title stays readable and greppable.
 *
 * WHO MAY WRITE. The admitted set is this node and the nodes paired to it:
 * those it pulls from and those it serves. A record from anyone else is
 * refused at the store, a locally written one included, so a node outside
 * its own set cannot write a note either.
 *
 * EMPTYING THE TRASH asks for consent from every node that holds copies: the
 * nodes this one pulls from, and its partners, the nodes that have pulled
 * from it (`notes/sync.h`) within FZN_NODE_NOTES_PARTNER_AGE_MS and are
 * still admitted -- a partner un-paired or revoked is not pinned, sec 451.
 * The conversation is driven by whichever side
 * pulls, so a purge completes as each of them next pulls or is pulled from.
 * A node silent a month is released from a purge queued a month ago, sec
 * 472, so a purge pinned to a node that never comes back does not wait for
 * ever.
 * On a node with none it goes at once. The reply says how many wait.
 */

#ifndef FZN_NODE_NOTES_H
#define FZN_NODE_NOTES_H

#include <stddef.h>
#include <stdint.h>

#include "../chain/authz.h"
#include "../local/vocabulary.h"
#include "../notes/import.h"
#include "../notes/purge.h"
#include "../notes/sync.h"
#include "../search/search.h"

struct fzn_node_records;

/* A partner that has not pulled for this long is not pinned by a new purge:
 * thirty days. It has not been holding the user's latest notes, and a purge
 * pinning a node that is gone would wait for ever. Whether it still holds
 * an old copy of what is emptied is the cost accepted. sec 434. */
#define FZN_NODE_NOTES_PARTNER_AGE_MS (30ull * 24u * 3600u * 1000u)

/* The nodes a notes store admits besides this one -- the nodes paired to
 * it, those it pulls from and the estate's members -- and the partners a
 * purge pins: AS MANY AS THE ESTATE HAS, sec 2088, each set grown to it.
 * At most 80 were once admitted, so in an estate of more hosts the notes of
 * the rest were refused, and emptying the trash beside more than 80
 * partners would not list them. */

/* What `add import` reads at once: a Keep note's file, 1 MiB, and a KNotes
 * calendar, 16 MiB. A file past either is refused and named, not cut. */
#define FZN_NODE_NOTES_IMPORT_FILE_MAX (1024u * 1024u)
#define FZN_NODE_NOTES_IMPORT_ICS_MAX (16u * 1024u * 1024u)
/* A page's mail parts kept, sec 1711: 32 MiB, under a second's puts. */
#define FZN_NODE_NOTES_IMPORT_BYTES (32u * 1024u * 1024u)

/* HOW MANY NOTES ONE `add import` TAKES, sec 991: an import of 8000 ran to
 * its end in one request and the host answered nobody for 23 s; a page
 * of this many is under a second, and the caller asks again from NEXT. */
#ifndef FZN_NODE_NOTES_IMPORT_BATCH
#define FZN_NODE_NOTES_IMPORT_BATCH 256u
#endif
/* AND HOW LONG ONE PAGE WORKS, sec 2013, in milliseconds: a page of 256
 * mails against 3000 held held the loop 2 to 4.5 s. Past this the page
 * ends after the entry it is on, and the caller asks again from NEXT,
 * so a request beside an import waits about this long at most. */
#ifndef FZN_NODE_NOTES_IMPORT_MS
#define FZN_NODE_NOTES_IMPORT_MS 50u
#endif

/* Remove the texts `keep` does not keep -- the node's shelf, in practice
 * (`fzn_node_shelf_collect`); `keep` is handed `keep_ctx`. Nonzero on
 * success, with the counts. sec 443. */
typedef int (*fzn_node_notes_collect_fn)(void *ctx,
                                         int (*keep)(void *keep_ctx, const uint8_t *root),
                                         void *keep_ctx, size_t *kept, size_t *removed);

/* PUSHING A TEXT, sec 448. `place` takes one span (`data`, a spool DATA
 * message) of the text `root` at `length` -- or, with `data` NULL, only says
 * whether it is whole -- setting `*complete`; nonzero when the span was
 * taken or the question answered. `span` writes the span from leaf `first`
 * this node would push, `*count` leaves; nonzero on success. Both are the
 * node's shelf, in practice. */
typedef int (*fzn_node_notes_place_fn)(void *ctx, const uint8_t *root, uint64_t length,
                                       const uint8_t *data, size_t data_len, int *complete);
typedef int (*fzn_node_notes_span_fn)(void *ctx, const uint8_t *root, uint64_t first,
                                      uint8_t *out, size_t cap, size_t *out_len,
                                      uint64_t *count);

/* A LISTING'S FLAGS carry this beside the note's own, which stop at 0x04:
 * the note's content is not here yet, so its title is empty. sec 514. */
#define FZN_NODE_NOTES_LIST_PENDING 0x80u

typedef struct fzn_node_notes {
	fzn_notes_store_t store;
	fzn_notes_author_t author;
	/* ITSELF FIRST, then the rest, allocated (secs 2074, 2088): `admitted_room`
	 * rows held, `fzn_node_notes_free` lets them go. The policy's. */
	fzn_notes_writer_t *admitted;
	size_t admitted_count, admitted_room;
	/* THE SETS IT OUTGREW, kept until `fzn_node_notes_free`: a
	 * conversation in flight holds a copy of the policy naming one. Each
	 * at least twice the last, so never more than the set itself, all told. */
	fzn_notes_writer_t *outgrown[48];
	size_t n_outgrown;
	/* How many of `admitted` the node was opened with -- itself, its
	 * peers and its pulls -- before any member proved by a chain. sec 445. */
	size_t base_count;
	/* The nodes this one pulls from, which a purge always asks; as many
	 * as it was opened with, allocated. */
	fzn_notes_writer_t *pulls;
	size_t pull_count;
	/* Where every note's content is sealed and opened, sec 514 -- the
	 * node's shelf. Both NULL and no note can be written, nor read past
	 * its meta. */
	fzn_notes_seal_fn seal;
	fzn_notes_open_fn open;
	/* Where this node's note records are chained, sec 517 -- its journal's
	 * stream 0. NULL and no note can be written. */
	fzn_notes_chain_fn chain;
	void *chain_ctx;
	/* Purges marked here that no purge record could be written for, sec
	 * 519: told to no follower of this node's stream, so only the pinned
	 * conversation carries them. The caller reads and logs it. */
	size_t purges_untold;
	/* Set when a note is first purged here, for a caller keeping blobs to
	 * collect them now: every blob the note's history names is named by no
	 * held note any more, and goes (sec 520). The caller clears it. */
	int purged_fresh;
	/* Collecting texts no note names, or NULL: then `remove text unused`
	 * says this node keeps none. sec 443. */
	fzn_node_notes_collect_fn collect;
	/* Taking and giving a pushed text's spans, or NULL. sec 448. */
	fzn_node_notes_place_fn place;
	fzn_node_notes_span_fn span;
	void *text_ctx;
	/* A SUBTREE SHARED OR UNSHARED BY HAND with `whom`, once it is, sec 1885: for
	 * the user's other devices to hear. `catch_up` a FZN_NOTES_SHARE_CATCH_UP_*.
	 * NULL tells nobody. */
	void (*share_told)(const uint8_t subtree[FZN_TREE_ID_LEN], const uint8_t whom[FZN_PUBKEY_LEN], int add,
	                   uint8_t catch_up);
	/* WHAT EACH PEER SAID IT HOLDS WHOLE, sec 1877, so that it is not offered again each
	 * round: allocated as peers are met, in RAM alone. Zeroed to begin with. */
	struct fzn_node_notes_whole **whole; /* each where it was made: a push holds one */
	size_t whole_count;
	/* WHAT THIS USER TICKED OR ADDED IN A LIST ANOTHER SHARES, sec 2195, until the
	 * sharer has it: read from the store once. `asked_fresh` is set as one is kept,
	 * for a caller to send it now; the caller clears it. */
	struct fzn_node_notes_asked **asked;
	size_t asked_count;
	int asked_read, asked_fresh;
	/* CONTACTS' OWN such, taken this minute. */
	uint64_t items_since_ms;
	/* THE STAMP AS THE LISTS CHANGED APART WERE LAST LOOKED AT (sec 2195), and
	 * as it stood the time before. */
	uint64_t join_seen, join_done;
	unsigned items_taken;
	/* The wall clock, in milliseconds. */
	uint64_t (*now_ms)(void);
	/* THIS USER, as a group knows one, sec 2286: a share with a group is for its members
	 * while this user is one. NULL, whatever group is held. */
	const uint8_t *(*self)(void);
	/* WHETHER `who` IS A CONTACT OF THIS USER'S NOW, sec 2289: what is shared with somebody
	 * by name is theirs while they are. What a group is given goes by who is in it, so a
	 * member who was removed as a contact, or never was one, has the group's alone. NULL,
	 * whoever a share names. */
	int (*stands)(const uint8_t who[FZN_PUBKEY_LEN]);
	/* Set when a write takes -- a note, a share, an import -- or emptying
	 * the trash leaves purges waiting, for a caller that converses on a
	 * timer to do so now instead; the caller clears it. sec 449. */
	int fresh;
	/* Notes one `add import` takes, sec 991: 0 for
	 * FZN_NODE_NOTES_IMPORT_BATCH; a suite gives fewer. */
	size_t import_batch;
	/* THE BYTES OF MAIL PARTS a page keeps before it ends, sec 1711; 0 for
	 * FZN_NODE_NOTES_IMPORT_BYTES, so a suite can make it small. */
	uint64_t import_budget;
	/* THE MILLISECONDS a page works, sec 2013; 0 for
	 * FZN_NODE_NOTES_IMPORT_MS. */
	uint64_t import_ms;
	/* A MAIL's PARTS AS FILES, sec 1640: set aside when a message is past
	 * what a note holds, and fetched back by `get note ID message`. NULL,
	 * such a message is refused as too long. Each part's name is its
	 * file's reference, 144 hex digits. */
	fzn_mail_keep_fn keep_part;
	fzn_mail_fetch_fn fetch_part;
	/* A FILE ON THIS HOST'S DISK KEPT AS ONE, sec 1853: its reference into
	 * `ref`. Nonzero when it is. NULL, the files beside an imported note stay
	 * where they are, and are said to. `part_ctx` is handed it. */
	int (*keep_file)(void *ctx, const char *path, uint8_t ref[FZN_NOTE_BLOB_REF_LEN]);
	void *part_ctx;
	/* THE BYTES OF FILES ONE ENTRY OF AN IMPORT PUTS IN THE CALL, sec 2179,
	 * asked at each page: past them the entry has a page to itself, for which
	 * `parts_apart` is set and `keep_part` may answer -1, and `file_apart`
	 * is asked of each file beside it, -1 while it is being put and 1 when
	 * `keep_file` may be: the page is then answered `error`, changed nothing,
	 * and is to be asked again. NULL, every one is put in the call. */
	uint64_t (*at_once)(void *ctx);
	int (*file_apart)(void *ctx, const char *path);
	int parts_apart;
	/* A MAIL'S PART READ BACK to write the mail, its folder or the part out, or
	 * to say its size, sec 2179: 1 when somebody else will answer the request, and what
	 * this call answers goes nowhere. NULL or 0, it is done in the call. */
	int (*read_apart)(void *ctx);
	/* AND LET GO when the mail is purged here, sec 1645: each part's file
	 * removed by the name it was kept by -- and an attachment's file, by
	 * its reference in hex (sec 1726). Not asked for a file another note
	 * still names; whether anything else holds it is the hook's to ask.
	 * NULL, a purged note's files stay. */
	void (*drop_part)(void *ctx, const char *name, size_t name_len);
	/* WHICH MAIL THIS USER HAS READ, sec 1693: a list among the estate's
	 * records (`node/records.h`), so each of the user's hosts reads it
	 * alike. NULL, none is kept: every mail lists unread and `set mail` is
	 * refused. */
	const struct fzn_node_records *records;
} fzn_node_notes_t;

/*
 * Set up over the node's store, signing as `self` with `sign`, ids from
 * `rng`, admitting `self` and the `peer_count` keys in `peers`, and pulling
 * from the `pull_count` keys in `pulls`, which should be among `peers`. As
 * many of either as there are, sec 2088; BACKEND with no memory for them.
 * `notes` is zeroed or opened before, whose sets are let go here;
 * `fzn_node_notes_free` lets them go.
 */
fzn_notes_err_t fzn_node_notes_init(fzn_node_notes_t *notes, const fzn_persist_ops_t *store,
                                    const fzn_hash_ops_t *hash, const fzn_sign_ops_t *sign,
                                    const fzn_random_ops_t *rng,
                                    const uint8_t self[FZN_PUBKEY_LEN],
                                    const uint8_t (*peers)[FZN_PUBKEY_LEN], size_t peer_count,
                                    const uint8_t (*pulls)[FZN_PUBKEY_LEN], size_t pull_count,
                                    uint64_t (*now_ms)(void));

/* WHAT IT ALLOCATED LET GO, sec 1877's word of what each peer holds whole and the writers
 * (sec 2074); before a second `fzn_node_notes_init`, which forgets where it was. No push may
 * be under way. */
void fzn_node_notes_free(fzn_node_notes_t *notes);

/* ADMIT THE ESTATE'S MEMBERS, proved by their chains (`node/members.h`):
 * the set becomes the one the node was opened with and these, each once.
 * Replaces the members admitted before, so one revoked since drops out. How
 * many were added. sec 445. Every one, however many (sec 2074): with no
 * memory for more, the members admitted before are kept, and SIZE_MAX said
 * for the caller to log. */
size_t fzn_node_notes_admit_members(fzn_node_notes_t *notes, const uint8_t (*keys)[FZN_PUBKEY_LEN],
                                    size_t count);

/* A peer's notes sync message (`notes/sync.h`), for `node/admin.h`'s remote
 * hook: answered from this node's store. 0 for what is not one. sec 432.
 * `shared` is a contact's request (sec 436), answered with only the notes
 * the subtrees shared with `sender` reach. */
size_t fzn_node_notes_remote(void *ctx, const uint8_t *sender, int shared,
                             const uint8_t *request, size_t request_len, uint8_t *reply,
                             size_t reply_cap);

/* How many blobs listings have opened since start, to fill the title cache
 * (sec 522): a listing answered from it opens none. For a suite to see. */
extern size_t fzn_node_notes_title_opens;

/* Whether a listing holds `root`'s title and labels. For a suite to see. */
int fzn_node_notes_title_cached(const uint8_t root[FZN_BLOB_HASH_LEN]);

/* READ ONE RECORD of `key`'s notes stream, at `seq`, into `out` -- the
 * node's journal store, in practice. Nonzero when it is held and fits. */
typedef int (*fzn_node_notes_read_fn)(void *ctx, const uint8_t key[FZN_PUBKEY_LEN],
                                      uint64_t seq, uint8_t *out, size_t cap, size_t *out_len);

typedef struct fzn_node_notes_index_tally {
	size_t filed;   /* note records the index took */
	size_t held;    /* note records it held already, or newer */
	size_t purged;  /* records of notes purged here, and purge records acted on */
	size_t skipped; /* records of no notes kind, or that will not read */
	int waiting;    /* stopped at a writer not admitted yet: the next round retries */
} fzn_node_notes_index_tally_t;

/*
 * ONE NOTE CLAIM ALONE, sec 555: a note record that came by reconciliation
 * rather than in a stream, filed exactly as the index files one -- by
 * `fzn_notes_put`, which admits its writer, verifies it, keeps it only if it
 * is the newest of its (note, writer), and refuses a note purged here.
 * `*wrote` (may be NULL) says whether anything changed. DENIED for a writer
 * not admitted yet, so the caller offers it again; PURGED; MALFORMED for a
 * record that is not a note record of a notes stream.
 */
fzn_notes_err_t fzn_node_notes_file(fzn_node_notes_t *n, const uint8_t *record, size_t len,
                                    int *wrote);

/*
 * FEED THE INDEX FROM A STREAM, sec 519: `key`'s notes stream from just past
 * `*cursor` to `to`, read through `read`, each record filed as a pulled one
 * would be. A note record goes through `fzn_notes_put`; a purge record from a
 * writer this node admits, verified, purges the note here as a PURGE from it
 * would. `*cursor` advances past every record dealt with, and stops before a
 * writer not admitted yet -- a member proved later is not a record lost.
 * Records of kinds that are not notes' are passed over.
 *
 * From a cursor of 0 this is the index rebuilt from the stream, which the
 * purge mark (sec 518) makes safe: a purged note's records are refused.
 */
fzn_notes_err_t fzn_node_notes_index_stream(fzn_node_notes_t *n, fzn_node_notes_read_fn read,
                                            void *ctx, const uint8_t key[FZN_PUBKEY_LEN],
                                            uint64_t *cursor, uint64_t to,
                                            fzn_node_notes_index_tally_t *tally);

/* A LIST ANOTHER SHARES, ticked and added to, sec 2195: `add item`, and `set note ID item N
 * check` or `uncheck`, of a list pulled from a contact are kept here and laid over it, each
 * item so marked with this flag while its sharer has not answered. The sharer's host takes
 * the request -- the local leg's own `item` message, with the item's words -- by
 * `fzn_node_notes_remote`. The caller sends them:
 *
 * `fzn_node_notes_ask_next` is the `at`th still to be sent, 0 where there is none: its
 * `key`, whose list it is, and the request, FZN_NODE_NOTES_ASK_MAX at most.
 * `fzn_node_notes_asked` is what came of asking one of the sharer's `hosts`: taken, refused
 * (0) or not answered (-1). 1 where that is the end of it, 0 where another host is to be
 * asked, a refusal being the list's only once all of them give it. `fzn_node_notes_asks_settle`
 * lets go of what the list pulled since shows, and of what a minute after it was taken still
 * does not; how many are left. */
#define FZN_NODE_NOTES_ITEM_WAITING 0x80u
#define FZN_NODE_NOTES_ASK_MAX 7960u
/* A LIST CHANGED ON TWO OF THIS USER'S DEVICES APART, made one with what each did in it,
 * where that can be known (sec 2195): to be asked now and then, and quick where nothing
 * has moved. How many were written. */
size_t fzn_node_notes_lists_joined(fzn_node_notes_t *n);
int fzn_node_notes_ask_next(fzn_node_notes_t *n, size_t at, uint8_t key[FZN_PUBKEY_LEN], uint8_t sharer[FZN_PUBKEY_LEN],
                            uint8_t *request, size_t cap, size_t *request_len);
int fzn_node_notes_asked(fzn_node_notes_t *n, const uint8_t key[FZN_PUBKEY_LEN], int taken, size_t hosts);
size_t fzn_node_notes_asks_settle(fzn_node_notes_t *n);

/* Whether a note the subtrees shared with `sender` reach has its text in the
 * blob `root`: the texts a contact may fetch from this node's shelf, sec 438.
 * Asked per request, so unsharing or moving a note out stops its text being
 * served at once. */
int fzn_node_notes_shares_blob(fzn_node_notes_t *n, const uint8_t *sender,
                               const uint8_t root[FZN_BLOB_HASH_LEN]);

/* Whether a note this node holds -- in its own tree or any sharer's -- has
 * its text in the blob `root`: what collecting the shelf keeps. sec 443. */
int fzn_node_notes_names_blob(fzn_node_notes_t *n, const uint8_t root[FZN_BLOB_HASH_LEN]);
/* Around a collection, on and then off, with no write between: what the trees name is
 * read once for all its blobs, not once a blob. sec 943. */
void fzn_node_notes_collecting(int on);

/* THE TEXTS THIS NODE'S NOTE HISTORY NAMES, sec 581, read once for a
 * collection: each collection calls this first, so a version kept, or a
 * purge's history let go, is seen by the pass that follows. */
void fzn_node_notes_history_refresh(fzn_node_notes_t *n);

/* THE i'TH OF THEM as last read, with its length, or 0 past the last: what a
 * host that was not told of a version until a newer one stood has to ask for.
 * COPIED OUT, sec 2209: a client answered while a peer is asked for one has the
 * list read again. */
int fzn_node_notes_history_text(size_t i, uint8_t root[FZN_BLOB_HASH_LEN], uint64_t *length);

/* What one push of texts did. */
typedef struct fzn_node_notes_text_tally {
	size_t offered; /* texts this node's notes name and it holds whole */
	size_t pushed;  /* of those, sent because the peer wanted them */
	size_t spans;
	size_t refused; /* the peer would not take them */
} fzn_node_notes_text_tally_t;

/* RELEASE THE PURGES THE SILENT PIN, sec 472: a purge queued more than
 * FZN_NODE_NOTES_PARTNER_AGE_MS ago stops waiting on each pinned node that
 * has not answered and has not pulled from this one in that long, and
 * finishes when none is left (`fzn_notes_purge_release`). Run each round,
 * and before the trash is emptied. 0 when the store would not read. */
int fzn_node_notes_release_purges(fzn_node_notes_t *n, size_t *released, size_t *finished);

/* PUSH THE TEXTS, sec 448: offer every text a note this node holds names,
 * and send the spans of each the peer wants, until it is whole there. A
 * pushed note whose text stayed on its writer was a note no one else could
 * read; the peer takes a text only for a note it holds, at that note's
 * length, from a sender it admits. */
int fzn_node_notes_push_texts(fzn_node_notes_t *n, const uint8_t *peer, fzn_notes_sync_ask_t ask, void *ask_ctx,
                              fzn_node_notes_text_tally_t *tally);

/* THE SAME PUSH AS STEPS, sec 636: begin writes the first offer, or sets
 * `*done` with nothing to offer; each step takes its answer -- NULL for
 * none -- and writes the next offer or span, or sets `*done`. 0 from
 * either on no answer or nonsense, which ends the push, as above. `request`
 * is the caller's, FZN_NODE_NOTES_TEXT_REQUEST_MAX at least: an offer's head
 * and a span of up to 24 KiB. The tally is the struct's. */
#define FZN_NODE_NOTES_TEXT_REQUEST_MAX (2u + FZN_BLOB_HASH_LEN + 8u + (24u * 1024u))

typedef struct fzn_node_notes_texting {
	fzn_node_notes_t *n;
	int phase;
	uint8_t roots[FZN_NOTES_MAX][FZN_BLOB_HASH_LEN];
	uint64_t lengths[FZN_NOTES_MAX];
	size_t n_roots, at;    /* the text offered or spanned */
	uint64_t first, count; /* its next span, and the last span's leaves */
	fzn_node_notes_text_tally_t tally;
	struct fzn_node_notes_whole *whole; /* the peer's, or NULL */
} fzn_node_notes_texting_t;

/* HOW LONG A PEER'S WORD THAT IT HOLDS A TEXT is good for: one that lost some is offered
 * them again within it, and asks for them itself sooner. */
#define FZN_NODE_NOTES_WHOLE_MS (24u * 3600u * 1000u)

/* `peer` WHOM, sec 1877: what they said they hold whole is not offered them again. NULL
 * offers everything. */
int fzn_node_notes_push_texts_begin(fzn_node_notes_texting_t *x, fzn_node_notes_t *n, const uint8_t *peer,
                                    uint8_t *request, size_t cap, size_t *request_len, int *done);

int fzn_node_notes_push_texts_step(fzn_node_notes_texting_t *x, const uint8_t *reply,
                                   size_t reply_len, uint8_t *request, size_t cap,
                                   size_t *request_len, int *done);

/* THE NOTES UNDER ONE PARENT IN BINARY, sec 1191: a FZN_CMD_NOTES `notes`
 * request answered, through `put`, by a row per note -- `list note`'s, or
 * `list shared KEY`'s for a sharer's key -- then a STATUS ok, or a STATUS
 * refusing it. A `stamp` request, sec 1199, by `get notes`' number, a row
 * and ok; `shares`, sec 1200, by `list share`'s rows; `note`, sec 1201, by
 * the note's fields and its text in pieces. 1 once answered, every refusal included; 0 when an answer could
 * not be written. */
/* The most bytes one answer message takes: the local leg's own bound,
 * which a note's text, up to 256 KiB, is sent in pieces under (sec 1201). */
#define FZN_NODE_NOTES_BINARY_MAX FZN_LOCAL_BINARY_MAX
typedef int (*fzn_node_notes_put_t)(void *ctx, const uint8_t *msg, size_t len);
int fzn_node_notes_binary(fzn_node_notes_t *n, fzn_origin_t origin, const uint8_t *msg, size_t len,
                          fzn_node_notes_put_t put, void *put_ctx);

/* THE ALARM QUEUE, sec 1632: the soonest instant strictly after `after`
 * (seconds since 1970 UTC) at which an event's or a task's alarm fires
 * (`pim/alarm.h`), the note's id and which of its alarms: 1, or 0 for
 * none. A floating time is read in the host's TZ, UTC where it names none.
 * Kept while no note is written and `after` stands, so asking every turn
 * of a loop walks the notes only when one changed. */
int fzn_node_notes_alarm_next(fzn_node_notes_t *n, int64_t after, int64_t *fire, uint8_t id[FZN_TREE_ID_LEN],
                              size_t *which);

/* Told an alarm that has come: the note, the instant, which of its alarms. */
typedef void (*fzn_node_notes_alarm_fn)(void *ctx, const uint8_t id[FZN_TREE_ID_LEN], int64_t fire, size_t which);

/* EVERY ALARM COME in (`after`, `until`], to `due` -- each item's first
 * there, coincident alarms of two items both told. How many were; 0
 * without a walk where the soonest is later. */
size_t fzn_node_notes_alarms_due(fzn_node_notes_t *n, int64_t after, int64_t until, fzn_node_notes_alarm_fn due,
                                 void *ctx);

/* The events and tasks read for the two above since start, and those walked for their next alarm:
 * after a note written, that note and its series, sec 2222. For a suite to see. */
extern size_t fzn_node_notes_items_read, fzn_node_notes_alarms_walked;

/* What is kept of them let go of, so the next is asked of the notes anew: how many were. */
size_t fzn_node_notes_items_forget(void);

/* The verbs above, for `node/admin.h`'s hook. 0 when `request` is not one. */
size_t fzn_node_notes_local(void *ctx, fzn_origin_t origin, const fzn_request_t *request,
                            char *reply, size_t reply_cap);

/* A LATER GROUP MEMBER'S FLOOR, sec 656: its joining act's time, whole
 * seconds, as milliseconds at the END of that second, so a note written
 * earlier in the second is withheld; UINT64_MAX past what fits. */
uint64_t fzn_node_notes_join_floor_ms(uint64_t joined_at_s);

/* WHETHER A SHARE WITH `sender` REACHES AN ATTACHMENT NAMING THE FILE
 * `root`, sec 1000: 1, or 0. Judged as a note's text is (sec 438), each
 * attachment's record against the sender's scope now, so unsharing the
 * folder stops the file at once. The attachments are found by an index of
 * their files' roots, read again when the notes stamp moves. */
int fzn_node_notes_shares_file(fzn_node_notes_t *n, const uint8_t *sender,
                               const uint8_t root[FZN_BLOB_HASH_LEN]);

/* WHETHER A NOTE NAMES THE FILE `root`, sec 1726 -- an attachment, or a
 * mail's part -- other than the note `except` (a tree id; NULL for any).
 * 1 also when the notes could not be read, so a file is never let go on a
 * guess. The same index as `fzn_node_notes_shares_file`. */
int fzn_node_notes_names_file(fzn_node_notes_t *n, const uint8_t root[FZN_BLOB_HASH_LEN],
                              const uint8_t *except);

/* AN IMPORT UNDER WAY, sec 1729: 1 while an `add import` page stopped
 * short within the last minute, with the entries read so far, since when
 * (seconds) and the name of what is imported; 0 otherwise. */
int fzn_node_notes_importing(uint64_t now_ms, uint64_t *done, uint64_t *since_s, char *what, size_t cap);
/* AND AN EXPORT, sec 1730: a folder's `get note FOLDER mbox|vcf|ics`
 * page that stopped short, with its whole (`*total` entries) beside. */
int fzn_node_notes_exporting(uint64_t now_ms, uint64_t *done, uint64_t *total, uint64_t *since_s, char *what,
                             size_t cap);

/* THE NOTES STORE OF THE ONE SEARCH, sec 1287 step 4: a `search/search.h`
 * store's run, `ctx` the node's notes. This user's tree and every tree
 * shared with it, newest edited first, at most FZN_NODE_NOTES_SEARCH_OPENS
 * notes opened; a note by its title, text or items, and labels, keyed by
 * its id and timed by its last edit. A trashed note, one pending purge,
 * and one whose content is not here are not found. `asker` NULL is this
 * user's, every tree here theirs; a contact's root key is answered only
 * the notes of this user's tree shared with it, as its share's sync
 * serves them (sec 1291). */
int fzn_node_notes_search(void *ctx, const fzn_search_query_t *q, const uint8_t *asker, fzn_search_emit_t emit,
                          void *emit_ctx);

/* WHAT IS SHARED WITH `contact`, AS ONE NUMBER, sec 1911: `fzn_notes_sync_scope_digest` of the
 * notes its shares reach, 0 where none does. */
uint64_t fzn_node_notes_share_digest(fzn_node_notes_t *n, const uint8_t contact[FZN_PUBKEY_LEN]);

#endif /* FZN_NODE_NOTES_H */
