/* Importing notes from Google Keep and KNotes exports. sec 429, the last of
 * phase 3 of the notes move.
 *
 * Ported from fuzzypickles' `notes_import` at 1e002a9, keeping its split and
 * its refusal to lose anything, and closing the gaps their copy has:
 *
 *   - THEIRS REFUSES A LONG NOTE because their blob path was never built.
 *     Here it is (secs 423-424): a text past what fits inline is sealed
 *     through the caller's `seal` hook and the note carries its reference.
 *   - THEIR KNOTES PARSER TRUNCATES SILENTLY. A folded line, and an
 *     unescaped value, past 8 KiB were cut with no count and no report --
 *     the data loss the rest of their file exists to refuse. Here nothing is
 *     cut: a value past FZN_NOTE_TEXT_MAX is the note refused and counted.
 *   - THEIR KEEP PARSER REFUSES A NOTE FOR A `\uXXXX` ESCAPE. Takeout escapes
 *     some characters that way; they are decoded to UTF-8 here, surrogate
 *     pairs included, and a lone surrogate is the one that is refused.
 *   - CHECKLISTS AND LABELS. Theirs refused a Keep checklist and dropped
 *     labels. `notes/note.h` has a LIST type and labels, so a checklist
 *     imports as a list, its items and their ticks intact, and Keep's labels
 *     come across.
 *
 * PARSING IS HERE AND THE FILE READ IS THE CALLER'S, as in fuzzypickles: this
 * library has no I/O, and the parsers are testable for it. A Takeout is a
 * directory of one-note files, and walking it is the caller's too.
 *
 * NEITHER SOURCE HAS A HIERARCHY, measured by fuzzypickles: Keep's labels are
 * flat and a note may carry several, so a label cannot be a parent, and
 * KNotes is flat VJOURNAL. So imported notes land flat under one folder the
 * caller names, and the user arranges them afterwards.
 *
 * NOTHING IS TRUNCATED, EVER. Import is one-shot, run when a user has least
 * context, and a silently shortened note is data loss found months later with
 * the export gone. A note that cannot come across whole is refused, counted
 * and named, so the user knows what did not while they still have the file.
 *
 * A SECOND IMPORT RECOGNISES WHAT THE FIRST BROUGHT by the source's creation
 * time and the title together. KNotes carries a UID and Keep carries no id at
 * all, so fuzzypickles' holder settled on the creation time, which survives a
 * user editing the note; the title is added because a time alone is shared by
 * notes made in the same millisecond. A note whose source gives no creation
 * time is imported every time, and counted as undated rather than pretended
 * deduplicated. One whose time matches a note held here whose content has
 * not arrived is refused as PENDING rather than guessed at (sec 577).
 */

#ifndef FZN_NOTES_IMPORT_H
#define FZN_NOTES_IMPORT_H

#include <stddef.h>
#include <stdint.h>

#include "author.h"
#include "../pim/mail.h"

/* One note as an export describes it, a VIEW into the parser's scratch that
 * is valid only during the callback it is handed to. For a LIST, `text` is
 * the encoded items, as `notes/note.h` lays them out. */
typedef struct fzn_notes_import_entry {
	uint16_t content_type;
	const uint8_t *title;
	size_t title_len;
	const uint8_t *text;
	size_t text_len;
	const uint8_t *labels; /* NUL-separated, as a note's are */
	size_t labels_len;
	uint8_t flags;           /* PINNED, ARCHIVED, TRASHED */
	uint64_t created_at_ms;  /* 0 when the source did not say */
	uint64_t edited_at_ms;   /* when it was changed last there, 0 where not said (sec 2195) */
	uint32_t colour;         /* 0xRRGGBBAA, 0 unset (sec 985) */
	/* Files the source keeps beside the note, however many, and the names
	 * of those that have one fit to open: NUL-separated, each a name in
	 * the note's own directory and never a path (sec 1853). What is not
	 * brought is said, so nothing is lost without a word (sec 985). */
	size_t attachments;
	const uint8_t *files;
	size_t files_len;
	/* CREATED IS THE FILE'S LAST CHANGE, in seconds, nothing in it saying when:
	 * two files of one name in two directories, copied in one go, are of one
	 * time, and only their text tells them apart (sec 2219). */
	int by_file_time;
} fzn_notes_import_entry_t;

/* Called once per note parsed. Nonzero stops the parse. */
typedef int (*fzn_notes_import_fn)(void *ctx, const fzn_notes_import_entry_t *entry);

/* A note an export holds that the parser could not take, and why. Its title
 * is what a user searches their export for, so it is given when known. */
typedef enum fzn_notes_import_refusal {
	FZN_NOTES_IMPORT_UNPARSED = 1, /* malformed, or empty */
	FZN_NOTES_IMPORT_TOO_LONG = 2, /* a field past what any note can hold */
	/* 3 was NO_SEAL, a text too long for inline with no seal hook: since
	 * sec 514 every note is sealed, and an author without a seal refuses. */
	FZN_NOTES_IMPORT_FAILED = 4,   /* the store, the seal or the author refused */
	/* A note made at the same time is held, its content not here yet, so
	 * whether this one is it cannot be told. Import again once it has
	 * arrived. sec 577. */
	FZN_NOTES_IMPORT_PENDING = 5,
	/* NOT REFUSED, AND SAID: an entry was imported though a held one of its type cannot
	 * be read here, and it may be that one changed since. The name given is the day the
	 * HELD one was made, as YYYY-MM-DD. Counted nowhere. sec 2440. */
	FZN_NOTES_IMPORT_UNREAD = 6
} fzn_notes_import_refusal_t;

/* How a refusal reaches the caller, so it can name the note. */
typedef void (*fzn_notes_import_refused_fn)(void *ctx, fzn_notes_import_refusal_t why,
                                            const uint8_t *title, size_t title_len);

/*
 * One Google Keep Takeout note: a single JSON object. NOT A JSON PARSER, as
 * fuzzypickles' was not, and it says so: it reads `title`, `textContent`,
 * `listContent`, `labels`, `isPinned`, `isArchived`, `isTrashed` and
 * `createdTimestampUsec` at the top level only -- depth is tracked, so a key
 * inside `attachments` cannot be taken for the note's own -- and the
 * `filePath` of each attachment, and leaves everything else alone. A note that
 * is nothing but a picture has neither title nor text and is one still. One note per call; `refused` (may be NULL) hears a
 * note that could not be taken.
 */
fzn_notes_err_t fzn_notes_import_keep(const uint8_t *json, size_t len, fzn_notes_import_fn fn,
                                      void *ctx, fzn_notes_import_refused_fn refused,
                                      void *refused_ctx);

/*
 * A NOTE AS A TEXT FILE, sec 2195: Markdown or plain, what most programs that
 * keep notes write and the only thing some can. `name` is the file's, without
 * its directory; its stem is the title. `saved_at_ms` is when the file was last
 * changed, its creation time where it says none.
 *
 * A file that opens with front matter (`---`, lines of `key: value`, `---`) of
 * `created`, `tags` or `labels`, `pinned` and `archived` alone has them read and
 * taken off; one with any other key keeps the whole of it as text, and its tags
 * are read all the same. A first line `# TITLE` that is the file's own name is
 * the title and taken off. One of nothing but `- [ ]` and `- [x]` lines is a
 * list. A picture named in it (`![x](name)`, `![[name]]`) in the same directory
 * comes with it, as a Keep note's does; the lines at the end that only name one
 * are taken off. Bytes that are not UTF-8 are read as Latin-1; UTF-16, and a
 * file with a NUL in it, is refused as UNPARSED. An empty file is an empty note.
 */
fzn_notes_err_t fzn_notes_import_text(const uint8_t *data, size_t len, const char *name, uint64_t saved_at_ms,
                                      fzn_notes_import_fn fn, void *ctx, fzn_notes_import_refused_fn refused,
                                      void *refused_ctx);

/*
 * A KNotes calendar: every VJOURNAL in it. SUMMARY is the title, DESCRIPTION
 * the text, CREATED the creation time. Folded lines are unfolded first, which
 * is not optional: iCalendar wraps at 75 octets, and a parser skipping it
 * would import the first 75 characters of every long note and call it done.
 */
fzn_notes_err_t fzn_notes_import_knotes(const uint8_t *ics, size_t len, fzn_notes_import_fn fn,
                                        void *ctx, fzn_notes_import_refused_fn refused,
                                        void *refused_ctx);

/*
 * AN ADDRESS BOOK, sec 1621: every card of a vCard 3.0 or 4.0 file, each an
 * entry of the PERSON type -- its name the title, its categories the labels,
 * its fields the text (pim/person.h). A card it cannot read is refused by
 * the name it had, UNPARSED or TOO_LONG, never cut. Undated: a card says
 * when it was revised, not when the person was met.
 */
fzn_notes_err_t fzn_notes_import_vcard(const uint8_t *vcf, size_t len, fzn_notes_import_fn fn, void *ctx,
                                       fzn_notes_import_refused_fn refused, void *refused_ctx);

/*
 * A CALENDAR's EVENTS, sec 1626: every VEVENT of an iCalendar file, each an
 * entry of the EVENT type (pim/event.h) -- its summary the title, its
 * categories the labels, its fields the text. A file's VJOURNALs are
 * KNotes' (fzn_notes_import_knotes), read from the same bytes. An event
 * with no start, or one that will not read, is refused by its summary.
 */
fzn_notes_err_t fzn_notes_import_events(const uint8_t *ics, size_t len, fzn_notes_import_fn fn, void *ctx,
                                        fzn_notes_import_refused_fn refused, void *refused_ctx);

/* A CALENDAR's TASKS, sec 1629: every VTODO, each an entry of the TASK
 * type (pim/task.h), as events are. */
fzn_notes_err_t fzn_notes_import_tasks(const uint8_t *ics, size_t len, fzn_notes_import_fn fn, void *ctx,
                                       fzn_notes_import_refused_fn refused, void *refused_ctx);

/* MAIL, sec 1636: one message as a `.eml` holds it, or an mbox of many --
 * a file whose first line opens `From ` -- split at each `From ` line
 * that follows an empty one, mboxrd's `>From` lines given their `From`
 * back. Each is an entry of the MAIL type (pim/mail.h): its title the
 * subject decoded, its text the message as it came, its creation time its
 * Date. A message naming neither sender nor Message-ID is refused as
 * unparsed, one past a note's text as too long -- unless `keep` is given:
 * then its attachments are set aside through it (pim/mail.h, sec 1640) and
 * the rest kept, refused as too long only if that rest is. A message
 * already naming a part set aside was not split here and is refused as
 * unparsed: its header is this library's. */
fzn_notes_err_t fzn_notes_import_mail(const uint8_t *data, size_t len, fzn_notes_import_fn fn, void *ctx,
                                      fzn_notes_import_refused_fn refused, void *refused_ctx, fzn_mail_keep_fn keep,
                                      void *keep_ctx);

/*
 * An import in progress: where notes go, how long texts are sealed, and the
 * tally. Hand `fzn_notes_import_take` to a parser with this as its context,
 * and `fzn_notes_import_refuse` as its refusal hook.
 */
#define FZN_NOTES_IMPORT_UNREAD_MAX 4u
typedef struct fzn_notes_import_run {
	const fzn_notes_author_t *author;
	uint8_t folder[FZN_TREE_ID_LEN];
	uint64_t now_ms;
	size_t imported;
	size_t already;  /* recognised from an earlier import, not written again */
	size_t undated;  /* imported with no creation time to recognise them by */
	size_t refused;  /* every refusal, whichever stage it came from */
	size_t pending;  /* of those, PENDING: import again once content arrives */
	size_t attached; /* with files beside them left in the export */
	size_t updated;  /* a later revision of a held item's UID, written over it (sec 1659) */
	/* Where refusals are named, or NULL. */
	fzn_notes_import_refused_fn on_refused;
	void *refused_ctx;
	/* A PAGE OF THE EXPORT, sec 991: the entries before FROM are passed
	 * over, and BATCH of them taken (0 for all); STOPPED once the next
	 * would pass the page. An entry is a note the parsers hand over or
	 * refuse, counted in the export's own order, so the same FROM finds
	 * the same place again. */
	size_t from, batch, seen;
	int stopped;
	/* AND BY THE BYTES IT KEPT, sec 1711: a page also ends once `budget`
	 * bytes of mail parts have been kept in it (0 for no bound), one entry
	 * taken at least -- a folder of mails with photos put gigabytes in one
	 * page's request, 256 entries each up to 16 MiB. `kept` counts them;
	 * `next` is the entry a stopped page ended before, the FROM to ask
	 * with next. */
	uint64_t kept, budget;
	size_t next;
	int in_take; /* a refusal from inside a take is that entry's, not another */
	/* AND BY ITS TIME, sec 2013: a page also ends once `clock_ms` reads
	 * `until_ms` or later after an entry taken (`late` set then), one entry
	 * taken at least -- a page of 256 mails against 3000 held held the
	 * host's loop 2 to 4.5 s, and nobody else was answered. `clock_ms`
	 * NULL or `until_ms` 0, no bound; a monotonic clock, as a wall clock
	 * stepped back would hold the page open. */
	uint64_t (*clock_ms)(void *ctx);
	void *clock_ctx;
	uint64_t until_ms;
	int late;
	/* HELD NOTES KEYED, sec 1713, and the keys kept between runs (sec
	 * 2013): `keyed` once this run has begun (0 to begin a run); `read`,
	 * the held notes read to be compared, for a caller or a test to see
	 * the cost. */
	int keyed;
	size_t read;
	/* HELD ONES OF THE ENTRY'S TYPE THAT CANNOT BE READ HERE, and that the entry is not as
	 * it stands, by length: each said once, sec 2440. Past this many, those are enough. */
	uint8_t unread[FZN_NOTES_IMPORT_UNREAD_MAX][FZN_TREE_ID_LEN];
	uint64_t unread_ms[FZN_NOTES_IMPORT_UNREAD_MAX];
	size_t unread_count, unread_said;
	/* TOLD OF EACH NOTE MADE, by its new id and the entry it was made
	 * from, or NULL: a mail another client had read is marked read here
	 * (sec 1694). Not for one held before or updated. */
	void (*made)(void *ctx, const fzn_notes_import_entry_t *entry, const uint8_t id[FZN_TREE_ID_LEN]);
	void *made_ctx;
	/* TOLD OF EACH NOTE WITH FILES BESIDE IT, sec 1853, by its id, just made
	 * or `held` since an earlier import: the files brought under it, and how
	 * many of them stay behind answered. NULL, all of a new note's do, and a
	 * held one's are not looked for. */
	size_t (*files)(void *ctx, const fzn_notes_import_entry_t *entry, const uint8_t id[FZN_TREE_ID_LEN],
	                int held);
	void *files_ctx;
	/* WHERE THE NEXT NEW NOTE GOES, asked just before it is made and written over
	 * `folder`: 0 where there is nowhere, which refuses it. NULL, `folder` as it
	 * is. sec 2195. */
	int (*place)(void *ctx, uint8_t folder[FZN_TREE_ID_LEN]);
	void *place_ctx;
	/* AN ENTRY WHOSE FILES ARE LARGE IS A PAGE'S ONLY ONE, sec 2179: with
	 * `entry_bounded`, one that would set aside more than `entry_max` bytes is
	 * left to a page of its own, `heavy` while it is taken -- so a host may
	 * put its files in steps and run that page again, having changed nothing.
	 * `ready` is asked before such an entry is made, of the files not yet
	 * under it (`held`, the note an earlier import made, or NULL), `after`
	 * where the page took one before it: 0 to take it, 1 to end the page
	 * before it, -1 when its files are being put. Then, or where a mail's
	 * part is, the run is `waiting`: nothing more is taken or refused, and
	 * the page is to be run again. */
	int entry_bounded, heavy, waiting;
	uint64_t entry_max;
	int (*ready)(void *ctx, const fzn_notes_import_entry_t *entry, const uint8_t *held, int after);
} fzn_notes_import_run_t;

/* WHETHER THE NEXT ENTRY IS ONE THIS PAGE TAKES, sec 1711, asked before
 * its parts are kept: a mail before the page, or past it, keeps none --
 * an mbox is read whole on every page, and each page put again the
 * attachments of every mail before it. Counts nothing. */
int fzn_notes_import_in_page(const fzn_notes_import_run_t *run);

/* The parser callback: create one note under the run's folder -- its content
 * sealed by the author, as every note's is since sec 514 -- unless an earlier
 * import brought it. */
int fzn_notes_import_take(void *run, const fzn_notes_import_entry_t *entry);

/* The parser refusal hook: count it, and pass it to the run's `on_refused`. */
void fzn_notes_import_refuse(void *run, fzn_notes_import_refusal_t why, const uint8_t *title,
                             size_t title_len);

#endif /* FZN_NOTES_IMPORT_H */
