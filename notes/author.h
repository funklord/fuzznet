/* Writing notes: create, edit, move and trash, as signed records. sec 426,
 * phase 3 of the notes move.
 *
 * Ported from fuzzypickles' `notes_service` create and edit at b419405, with
 * a move added. Each operation builds a note body (`notes/note.h`), places it
 * (`tree/tree.h`), signs it as this host at the next sequence and hands it to
 * `fzn_notes_put` -- THE SAME ADMISSION AN ARRIVING RECORD GOES THROUGH. A
 * locally authored note is not privileged: a host outside its own admitted set
 * cannot write one either, and that is the answer rather than a special case.
 *
 * A NOTE ID IS RANDOM, NOT DERIVED FROM THE CONTENT. Content-addressing would
 * make two notes with the same text one node, so writing "milk" twice would
 * silently be one note and editing one would move the other.
 *
 * AN EDIT IS SUPERSESSION, which the store already does: a new record for the
 * same note at a higher sequence. What an edit must NOT change matters as much
 * as what it does:
 *
 *   - the note's parent and its place among siblings, so editing cannot move;
 *   - its content type, so renaming a checklist does not turn it into prose;
 *   - its creation time, which is the note's and not the last edit's;
 *   - every field the edit does not name, and every flag it does not set or
 *     clear -- renaming a note must not discard its text, unpin it, or bring
 *     it back from the trash.
 *
 * IT WRITES THIS HOST'S OWN CLAIM, OVER THE VERSION SHOWN. The placement and
 * fields are taken from the version the view shows (`row` below), which is
 * another device's after a sync where that was written over this host's own,
 * and the record names every other writer's claim this host holds as what it
 * was written over (`notes/note.h`, version 4, sec 1987). So a person's
 * devices editing in turn converge on one note; two edits made apart are both
 * shown, a conflict, until the next edit -- which names both -- settles it.
 * `tree/` still refuses to pick a winner: the writer picks, by having seen --
 * and where a client says what it saw (`seen` below, sec 2011), by that: a
 * version that came while somebody typed is kept beside the edit.
 *
 * A MOVE is an edit of placement only: a new parent, at the end of its
 * children. It can make a cycle, which `tree/` reports rather than forbids;
 * only a note made its own parent is refused, since that one is never meant.
 *
 * EVERY NOTE'S CONTENT IS A SEALED BLOB, since sec 514 (the design is sec
 * 511): the record carries the meta, and title, text and labels are the
 * payload `seal` puts in a blob. The meta's key is WRAPPED under the note's
 * wrap key (sec 520), which a create draws and keeps beside the store before
 * anything is sealed, and which a content edit needs: a note whose wrap key
 * is not here yet is PENDING to edit, as one whose blob is not. An edit naming a content field opens the
 * held payload through `open`, changes it, and seals a new blob under a new
 * key; an edit of flags or colour, and a move, keep the reference, since the
 * same content under the same key is not a key reused. A note whose blob is
 * not here yet can be pinned, trashed and moved, and its content not edited:
 * PENDING.
 *
 * EVERY RECORD IS CHAINED, since sec 517 (the design is sec 511): `chain`
 * signs the body as the next record of this host's notes stream, naming the
 * one before, and hands the record back -- the node's journal, in practice
 * (`node/journal.h`). The journal is the note's history; the store this
 * writes into after is the index of each claim's latest record, which a view
 * reads. Room in that index and this host's own admission are checked BEFORE
 * the chain is asked, so a write the index would refuse leaves nothing in the
 * history either.
 */

#ifndef FZN_NOTES_AUTHOR_H
#define FZN_NOTES_AUTHOR_H

#include <stddef.h>
#include <stdint.h>

#include "view.h"
#include "../log/retain.h"
#include "../session/random.h"

/* Seal a payload into a blob and fill its reference -- the node's shelf, in
 * practice (`node/shelf.h`). Nonzero on success. */
typedef int (*fzn_notes_seal_fn)(void *ctx, const uint8_t *payload, size_t len,
                                 fzn_note_blob_ref_t *ref);

/* Open a blob back into its payload. Nonzero on success, with `*out_len` the
 * payload's length; zero when it is not here, or will not open. */
typedef int (*fzn_notes_open_fn)(void *ctx, const fzn_note_blob_ref_t *ref, uint8_t *out,
                                 size_t cap, size_t *out_len);

/* Sign `body` as the next record of `issuer`'s notes stream -- `kind` on
 * FZN_NOTE_STREAM, about `subject`, naming the stream's last record -- keep
 * it, and copy it into `record`, `cap` bytes, `*record_len` of them. Nonzero
 * on success. The kind is FZN_NOTE_KIND for a note, FZN_NOTE_PURGE_KIND for
 * a purge (sec 519). */
typedef int (*fzn_notes_chain_fn)(void *ctx, const uint8_t issuer[FZN_PUBKEY_LEN],
                                  const fzn_sign_ops_t *sign, uint32_t kind,
                                  const uint8_t subject[FZN_SUBJECT_LEN], const uint8_t *body,
                                  size_t body_len, uint64_t now_ms, uint8_t *record,
                                  size_t cap, size_t *record_len);

/* Everything writing a note needs. All borrowed. `view` is scratch, since an
 * edit of another writer's note and a create's placement both read the tree. */
typedef struct fzn_notes_author {
	const fzn_notes_store_t *store;
	fzn_notes_view_t *view;
	/* This host's key, which `sign` signs as and verifies with. */
	const uint8_t *issuer;
	const fzn_sign_ops_t *sign;
	const fzn_random_ops_t *rng;
	/* The admitted set this host's own records go through. */
	fzn_notes_policy_t policy;
	/* Where content goes and comes from, sec 514: both are required. */
	fzn_notes_seal_fn seal;
	fzn_notes_open_fn open;
	void *text_ctx;
	/* Where records are chained, sec 517: required. */
	fzn_notes_chain_fn chain;
	void *chain_ctx;
	/* WHICH VERSION OF A NOTE an edit or a move is of, where the view shows
	 * more than one (sec 1987): 0 for this host's own where it is one, else
	 * the first; N for the Nth, from 1, in the view's order. */
	size_t row;
	/* THE VERSION THE PERSON SAW, sec 2011: NULL for unsaid, else the
	 * FZN_NOTE_BASE_LEN bytes naming it (`fzn_notes_version_of`). Said, an
	 * edit names no version the view shows but that one -- and, where `row`
	 * is set, those beside it, which the person was shown -- and where the
	 * version edited is another writer's and not that one, it names none:
	 * a version that came while somebody typed stays beside the edit, a
	 * conflict, rather than being written over unseen. */
	const uint8_t *seen;
} fzn_notes_author_t;

/* A NOTE'S CONTENT, READ: `node`'s meta into `meta`, and its payload, opened
 * through `open` into `buf`, into `out`'s title, text and labels. The content
 * key is unwrapped under the note's wrap key in `store` (sec 520) and handed
 * to `open` only; `meta` keeps it wrapped, as the record does. SHAPE for a
 * node that is no version-3 note; PENDING when this store holds no wrap key
 * for it, the blob does not open, or `open` is NULL -- `meta` is filled
 * either way. */
fzn_notes_err_t fzn_notes_read(const fzn_notes_store_t *store, fzn_notes_open_fn open,
                               void *ctx, const fzn_tree_node_t *node, fzn_note_meta_t *meta,
                               uint8_t *buf, size_t cap, fzn_note_t *out);

/* The blob reference in `node`'s meta: nonzero for a version-2 note. What
 * every scan for the texts a tree names reads, sec 514. */
int fzn_notes_ref_of(const fzn_tree_node_t *node, fzn_note_blob_ref_t *ref);

/* WHAT NAMES A VERSION, sec 2011: the first FZN_NOTE_BASE_LEN bytes of the
 * hash of the claim `id` by `writer` as `store` holds it -- what a later
 * version names it by among its bases (`notes/note.h`). 0 when the store
 * holds no such claim. */
int fzn_notes_version_of(const fzn_notes_store_t *store, const uint8_t id[FZN_TREE_ID_LEN],
                         const uint8_t writer[FZN_PUBKEY_LEN], uint8_t out[FZN_NOTE_BASE_LEN]);

/* Which fields an edit replaces. A field not named keeps what it said. */
#define FZN_NOTES_EDIT_TITLE  0x01u
#define FZN_NOTES_EDIT_TEXT   0x02u
#define FZN_NOTES_EDIT_LABELS 0x04u
#define FZN_NOTES_EDIT_COLOUR 0x08u
#define FZN_NOTES_EDIT_FIELDS                                                                 \
	(FZN_NOTES_EDIT_TITLE | FZN_NOTES_EDIT_TEXT | FZN_NOTES_EDIT_LABELS                    \
	 | FZN_NOTES_EDIT_COLOUR)

/* The flags an edit may set or clear: pinned, archived, trashed. */
#define FZN_NOTES_EDIT_FLAGS                                                                  \
	(FZN_NOTE_FLAG_PINNED | FZN_NOTE_FLAG_ARCHIVED | FZN_NOTE_FLAG_TRASHED)

/*
 * A new note under `parent` (all-zero for the top level), at the end of its
 * children. `fields` supplies title, text, labels, colour and flags; its
 * times are ignored and set to `now_ms`. `content_type` must be one this
 * build may write. `id_out` receives the new id.
 */
fzn_notes_err_t fzn_notes_create(const fzn_notes_author_t *author,
                                 const uint8_t parent[FZN_TREE_ID_LEN], uint16_t content_type,
                                 const fzn_note_t *fields, uint64_t now_ms,
                                 uint8_t id_out[FZN_TREE_ID_LEN]);

/* The same, with the note's creation time given rather than now: an import
 * keeps the time its source says the note was made, which is also what a
 * second import recognises it by (`notes/import.h`), and when it was changed last
 * there, no later than now. 0 means now, of either. */
fzn_notes_err_t fzn_notes_create_dated(const fzn_notes_author_t *author,
                                       const uint8_t parent[FZN_TREE_ID_LEN],
                                       uint16_t content_type, const fzn_note_t *fields,
                                       uint64_t created_at_ms, uint64_t edited_at_ms,
                                       uint64_t now_ms,
                                       uint8_t id_out[FZN_TREE_ID_LEN]);

/*
 * Rewrite the fields `which` names from `with`, set the flags in `set` and
 * clear those in `clear` (both within FZN_NOTES_EDIT_FLAGS, and not the same
 * flag in both), keeping everything else. ABSENT for a note no writer holds.
 */
fzn_notes_err_t fzn_notes_edit(const fzn_notes_author_t *author,
                               const uint8_t id[FZN_TREE_ID_LEN], unsigned which,
                               const fzn_note_t *with, uint8_t set, uint8_t clear,
                               uint64_t now_ms);

/* Put a note under `parent`, at the end of its children. MALFORMED for a
 * note made its own parent; ABSENT for a note no writer holds. */
fzn_notes_err_t fzn_notes_move(const fzn_notes_author_t *author,
                               const uint8_t id[FZN_TREE_ID_LEN],
                               const uint8_t parent[FZN_TREE_ID_LEN], uint64_t now_ms);

/*
 * A NOTE'S HISTORY TRIMMED BY THE RULES, sec 581: of `rules`, those for
 * history (`log/retain.h`), the rest passed over. Each note's kept versions,
 * newest first, are weighed as one list: `age` by when the version was
 * written, `count` by how many newer ones precede it, `size` by the bytes of
 * the newer ones -- a version's record and its text. A version goes when a
 * prune rule marks it and no keep rule protects it, or, under `policy
 * history drop`, when no keep rule protects it. `*removed` counts them.
 */
fzn_notes_err_t fzn_notes_history_trim(const fzn_notes_store_t *store,
                                       const fzn_retain_rule_t *rules, size_t n_rules,
                                       uint64_t now_ms, size_t *removed);

/* EVERY EARLIER VERSION HELD, TOLD, sec 2138: `id` its note, a note's together
 * and newest first, with the bytes a size rule counts. 1, or 0 where the store
 * would not read. */
int fzn_notes_history_held(const fzn_notes_store_t *store, fzn_retain_held_fn fn, void *ctx);

#endif /* FZN_NOTES_AUTHOR_H */
