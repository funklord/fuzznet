/*
 * The notes surface as a widget other software hosts. sec 439, phase 5 of
 * the notes move.
 *
 * fuzzypickles' `notes_widget` spoke its own control protocol to its own
 * daemon; this one speaks fuzznet's local grammar -- the note, share and
 * received verbs of `node/notes.h` and `node/admin.h` -- one request line at
 * a time. What it needs from its host is exactly two things, as theirs did: a
 * way to ask the node, handed in, and somewhere to say what happened.
 *
 * THE WAY TO ASK IS A CALLBACK, not a socket: `fzn_notebook_view_socket_ask`
 * is the one a host uses, over `local/client`, and a test hands in one that
 * answers through `node/notes.c` in the same process. So the widget is tested
 * against the real verbs and no daemon.
 *
 * WHAT IT CARRIES FROM fuzzypickles, as sec 422 listed:
 *
 *   - THE UN-SHARE WARNING, before anybody shares: what a contact has
 *     fetched stays with them, and unsharing stops only what comes next.
 *     Said beside the controls rather than in a dialog, so it is read before
 *     the click and not after.
 *   - A NODE THAT DOES NOT ANSWER SAYS SO. Their sec 112 found the widget
 *     showing an empty notebook and saying nothing when the daemon was
 *     unreachable; a hosted widget has no status line of the window's to
 *     lean on, so it owes its host the state itself. "Nothing here yet" and
 *     "the node did not answer" are different words.
 *   - A REFRESH KEEPS THE READER'S PLACE. Their b32b2c7: restoring the open
 *     note's selection scrolled the list back to it on every poll.
 *
 * A SHARED TREE IS READ-ONLY HERE as it is at the node: picking a contact's
 * tree turns the editing controls off, and every read goes through `list
 * shared` and `get shared`.
 *
 * TEXT TRAVELS THROUGH FILES. A request line is 512 bytes and a note's text
 * may be 256 KiB with newlines in it, so saving writes a temporary file and
 * asks `set note ID file PATH`, and opening asks `get note ID file PATH`,
 * which the node answers from the note's sealed blob (sec 514). The node
 * reads and writes them as itself, which is why the verbs need the node's
 * own user.
 *
 * NO Q_OBJECT AND THEREFORE NO moc, on sec 140's rule: buttons connect to
 * lambdas, and the log is a callback rather than a signal.
 */

#ifndef FZN_GUI_NOTEBOOK_VIEW_H
#define FZN_GUI_NOTEBOOK_VIEW_H

#include "asked.h"

#include <QByteArray>
#include <QHash>
#include <QList>
#include <QDate>
#include <QString>
#include <QStringList>
#include <QWidget>

#include <cstddef>
#include <cstdint>
#include <functional>

class QCheckBox;
struct fzn_gui_rpc;
struct fzn_rpc_note_at;
class QComboBox;
class QVBoxLayout;
class QLabel;
class QLineEdit;
class QListWidget;
class QListWidgetItem;
class QPlainTextEdit;
class QPushButton;

/* Send one request line, without its newline, and write the reply line into
 * `reply`; the reply's length, or 0 when the node did not answer. */
typedef size_t (*fzn_notebook_view_ask_t)(void *ctx, const char *line, char *reply,
                                         size_t reply_cap);

/* The host's: `ctx` is the node's socket path, a `const char *`. */
size_t fzn_notebook_view_socket_ask(void *ctx, const char *line, char *reply, size_t reply_cap);

class fzn_notebook_view : public QWidget {
public:
	fzn_notebook_view(fzn_notebook_view_ask_t ask, void *ask_ctx, QWidget *parent = nullptr);
	~fzn_notebook_view() override;

	/* One line for the host's log: what was done, or why it was not. */
	void set_log(std::function<void(const QString &)> log) { m_log = std::move(log); }
	/* WHAT THE PERSON SHOULD SEE NOW, sec 990: a refusal of what they just
	 * did, said inline as well as logged -- in the host's own way when it
	 * gives one, in the status line otherwise. */
	void set_notice(std::function<void(const QString &)> notice) { m_notice = std::move(notice); }

	/* Re-read the trees, the open folder and the open note. The host calls
	 * it when the surface is shown and on its own timer; nothing here polls. */
	void refresh();

	/* AN EVENT THE HOST READ, sec 1638: the host owns the subscription
	 * (`fzn_rpc_node_events_*`) and hands each `event SUBJECT NAME` here.
	 * On `alarm` the note's title is read, said in the status line and the
	 * log, and handed to the alarm callback -- the host's to turn into a
	 * desktop or phone notification, which a widget posting its own would
	 * double. Other subjects are the host's refresh. */
	void on_event(const QString &subject, const QString &name);
	/* THE OPEN TASK marked done, or not, by the node (sec 1641): whether
	 * it took it. */
	bool mark_done(bool done);
	/* AN ALARM PUT OFF `seconds`, or with 0 dismissed (sec 1665), by the
	 * note id the alarm callback was handed: the host's notification
	 * calls it from its own Snooze and Dismiss. Each of the item's alarms
	 * is acknowledged, so the dismissal travels with the note to this
	 * user's other hosts. Whether the node took it. */
	bool put_off_alarm(const QString &id, int seconds);
	/* THE OPEN MAIL's ATTACHMENT `index`, as the attachments chooser lists
	 * them (sec 1643), written out alone by the node to `path` -- empty to
	 * ask with a file dialog, named as the sender named it. Whether it was
	 * written. */
	bool save_part(int index, const QString &path);
	/* THE OPEN MAIL's ATTACHMENT `index` IMPORTED, sec 1666: an
	 * invitation's calendar, or a card, into the folder open, by the
	 * same import as a file's -- so a meeting moved or called off by a
	 * later mail replaces the one held (secs 1659, 1661). Offered as Add
	 * to calendar or Add to address book for those types only. Whether it
	 * was imported. */
	bool import_part(int index);
	void set_alarm(std::function<void(const QString &id, const QString &title)> alarm)
	{
		m_alarm = std::move(alarm);
	}

	/* THE ACTIONS, public because a headless test cannot drive the input
	 * dialogs and double-clicks that reach them. Each says what happened
	 * through the log, and returns whether the node took it. */
	bool open_tree(const QString &contact); /* empty for this user's own */
	bool descend(const QString &id, const QString &title);
	bool ascend();
	/* Into the note open, where something lies under it. */
	bool go_under();
	QString under() const; /* the button's words, or empty */
	/* A NOTE OPENED BY ID, sec 1663: the list shows its folder, its row
	 * chosen, and the editor is scrolled into view. False where it was not
	 * opened -- and where it was but its folder could not be reached, the
	 * list left where it stood and that said (sec 2036), so that a host
	 * does not then make something in the folder the list stands at. */
	bool open_note(const QString &id);
	/* AS IT IS ON THE NODE, an edit of it not saved left behind: open_note
	 * saves one first, whichever note is asked for (sec 2195). */
	bool open_afresh(const QString &id);
	/* A HOST THAT ANSWERS BINARY ITSELF, sec 1201 -- an in-process node, or
	 * a test of one -- gives the view's typed client that answer, as the
	 * typed client's `binary_answer` takes it; null takes it back. */
	void answer_binary(int (*answer)(void *ctx, const uint8_t *msg, size_t len, uint8_t *reply,
	                                 size_t reply_cap, size_t *reply_len),
	                   void *ctx);
	bool new_note(const QString &title);
	/* WHAT THE New note BUTTON DOES, sec 1757: a note of what was typed in
	 * the title and the text while none was open, "Untitled" where no title
	 * was. */
	bool new_note_typed();
	bool new_folder(const QString &title);
	/* An address-book entry, sec 1624: its fields then edited as lines,
	 * `KIND (TYPE) *: VALUE`. */
	bool new_person(const QString &name);
	/* A calendar event, sec 1628: made on today's date, all day, its fields
	 * then edited as lines. */
	bool new_event(const QString &summary);
	/* AND ON A DAY CHOSEN, sec 1682 -- the calendar's "New event on this
	 * day" -- all day on `day`, saved so; then edited as the other is. */
	bool new_event(const QString &summary, const QDate &day);
	/* A task, sec 1629: made with no fields, then edited as lines. */
	bool new_task(const QString &summary);
	/* CHECKLISTS, sec 442: a list's items are lines `[ ] text` and
	 * `[x] text` in the body, which is read-only for a list; they change
	 * one at a time through these. */
	bool new_list(const QString &title);
	bool add_item(const QString &text);
	bool toggle_item(int index);
	/* sec 453: the item at `index` goes, and the ones after move up. */
	bool remove_item(int index);
	/* ITEM `index`'s WORDS changed, its tick kept (sec 2195). */
	bool change_item(int index, const QString &text);
	/* MOVING, sec 453: cut the open note, open the folder it goes to, and
	 * move it there. The node refuses a folder under its own descendant. */
	bool cut();
	bool move_here();
	bool save();
	bool trash();
	bool restore();
	bool empty_trash();
	/* WHAT THE BUTTONS DO, inline rather than in a dialog (sec 529): Empty
	 * trash asks first in a bar under the trash row, since an erase cannot
	 * be undone, and New folder asks its name in a row of its own. Each row
	 * goes on Cancel, or once its action is taken. */
	void ask_empty_trash();
	void ask_new_folder();
	/* `backfill` for a group, sec 986: -1 the group's own setting, 1 a
	 * member who joins later gets what was shared before, 0 not. */
	bool share_with(const QString &contact, int backfill = -1);
	bool unshare_with(const QString &contact);
	void show_trash(bool on);
	/* PINNED AND ARCHIVED, sec 444: a pinned note is marked and listed
	 * first; archived notes are a view of their own, as the trash is. */
	void show_archived(bool on);
	bool pin(bool on);
	bool archive(bool on);
	/* A KNotes .ics, a Keep .json or a Takeout directory into the folder
	 * open, sec 440; the Import button reaches it behind a file dialog. */
	bool import_file(const QString &path);
	/* A FOLDER WRITTEN OUT, secs 1655-1656: the folder open -- the top when
	 * none is -- as one file, `format` FZN_RPC_FOLDER_*: its mail as an
	 * mbox, its address book as a .vcf, its events and tasks as an .ics.
	 * The node writes it; a phone's picked place is staged (sec 1532). The
	 * Export button reaches it behind a save dialog offering the three, the
	 * kind the folder lists most of offered first (export_kind). */
	bool export_folder(const QString &path, int format);
	int export_kind() const;
	/* THE FOLDER OPEN AND ALL UNDER IT AS FILES, sec 2195, in a new directory in
	 * `dir`: `local/notes_out.h` says how each is written. */
	bool export_files(const QString &dir);
	/* FILES IN A FOLDER, sec 1001: the file at `path` put and attached to
	 * the folder open (sec 1000); the open attachment's file fetched --
	 * from this user's hosts, or the friend sharing it -- or saved to
	 * `path` once here. The buttons reach these, with the folder (`to`)
	 * and the file (`of`) that were open when they were pressed. */
	bool attach_file(const QString &path, const QString &to = QString());
	/* Where the button puts one: under the note open, or in the folder. */
	QString attach_to();
	/* LONG WORK RUNNING here (sec 1710) -- an import, an export, a file
	 * taken -- and stopping it. Each is begun and said when it ends, the
	 * person going on meanwhile. */
	bool working() const;
	void stop();
	bool fetch_attachment();
	bool save_attachment(const QString &path, const QString &of = QString());
	/* A NOTE'S HISTORY, sec 603: its earlier versions as the node keeps
	 * them (sec 581), the history chooser under the editor reaching these.
	 * `n` counts from 0, the oldest first as `list history` lists them; -1
	 * is the current version. A version is shown read-only, and the reader
	 * stays on it across a refresh until they choose another or open
	 * another note. Restoring saves the version shown as the note's
	 * current one -- a new version, so the one it replaces is kept too. */
	bool view_version(int n);
	bool restore_version();
	/* A NOTE CHANGED ON TWO DEVICES AT ONCE, sec 1987: each version is a row
	 * of its own, said, and opened read-only; keeping one makes it the note,
	 * the other going to its history. `row` counts the note's rows from 0, as
	 * the list shows them; -1 is no version chosen. */
	bool open_version(const QString &id, int row);
	bool keep_version();
	int open_row() const { return m_open_row; }
	/* The version a save says it saw, sec 2011, in hex; empty for none. */
	QString seen_version() const { return QString::fromLatin1(m_seen.toHex()); }
	/* The open note's earlier versions, each by its date and time, oldest
	 * first; and which is shown, -1 for the current. The choosers group
	 * them by day, newest first (sec 605). */
	QStringList history() const { return m_versions; }
	int viewing() const { return m_viewing; }

	/* WHAT IS ON SCREEN, for a host and a test. */
	QListWidget *list() const { return m_list; }
	QString status() const;
	QString location() const;
	QString title_text() const;
	/* THE TREES ON OFFER, as the chooser names them (sec 988). */
	QStringList tree_choices() const;
	/* THE OPEN NOTE'S LABELS as the field shows them, comma-separated
	 * (sec 983). */
	QString labels_text() const;
	void set_labels_text(const QString &text);
	QString body_text() const;
	QString shared_with() const;
	/* Whom the open note can be shared with: contacts by name, then groups
	 * as `@NAME` (sec 471). */
	QStringList share_targets() const;
	QString warning() const;
	bool editable() const;
	QString open_id() const { return m_open; }
	/* The note cut and waiting to be moved; empty when none is. */
	QString cut_id() const { return m_cut; }
	/* The ids listed, in order, as the list shows them. */
	QStringList listed_ids() const;
	/* The rows' text, in the same order, as a person reads them. */
	QStringList listed_texts() const;

private:
	/* One request; the reply's detail past the status word into `detail`,
	 * and its status: 1 ok, 0 refused (detail says why), -1 no answer. */
	int ask(const QString &line, QString *detail);
	/* THE WRITES THROUGH THE TYPED CLIENT, sec 1218: in binary on a host's
	 * socket. 1 done; 0 refused, the node's words in `*why`. */
	int note_add(uint16_t type, const QString &title, QString *id_or_why);
	int note_set(const QString &id, int field, const QByteArray &value, QString *why,
	             const fzn_rpc_note_at *at = nullptr);
	int note_item(int what, int index, const QString &text, QString *why);
	/* What was ticked (1), unticked (0) or added (-1) here in the list open,
	 * another's, by its words, until it is seen not to have stayed. */
	void say_of_asked(const QStringList &items, int waiting);
	/* Where that is said: under the list, since on a phone the list is
	 * scrolled to and the status is above it. */
	QLabel *m_item_said;
	QHash<QString, int> m_asked_here;
	QString m_asked_of;
	bool m_asked_waited = false; /* m_item_said tells of what waits */
	/* The title taken up, chosen whole where it is still `placeholder`. */
	void start_in_title(const QString &placeholder);
	int note_text(const QByteArray &text, QString *why, const fzn_rpc_note_at *at = nullptr);
	int note_share(const QString &to, int add, int catch_up, QString *why);
	void say(const QString &line);
	void tell(const QString &line);
	/* AN ITEM AS IT WAS SHOWN, found again in the list as it is now: another
	 * device may have moved it since. False where it is gone, said.
	 * `was` is its words, `words_at` those at a line now. */
	bool item_now(int *index, const QString &was);
	QString words_at(int index) const;
	bool change_item(int index, const QString &text, const QString &was);
	void change_item_started(int index);
	void item_entered();
	bool eventFilter(QObject *watched, QEvent *event) override;
	/* The item whose words the field holds to be changed, as it was; none
	 * where the field makes a new one. */
	int m_changing = -1;
	QString m_changing_was;
	QPoint m_pressed_at;
	void fail(const QString &line);
	void refresh_trees();
	void refresh_list();
	void refresh_note();
	void refresh_shares();
	void refresh_history();
	bool show_version(int n);
	void choose(int n);
	/* The items `get` names -- `get note ID`, or `get history ID N` --
	 * as `[ ] TEXT` and `[x] TEXT` lines, every page; their ticks into
	 * `ticks` when given. */
	QStringList items_of(const QString &get, QList<bool> *ticks, int *waiting = nullptr);
	void set_status(const QString &text);
	bool shared() const { return !m_tree.isEmpty(); }
	bool folders_of(const QString &id, QStringList *path, QStringList *titles, QString *why);
	void reveal_open();
	QListWidgetItem *row_of(const QString &id) const;
	int rows_of(const QString &id) const; /* more than one for a note of two versions */
	/* A note opened where the list already is: a row chosen. */
	bool open_here(const QString &id, int row = -1);
	QString parent_id() const;

	fzn_notebook_view_ask_t m_ask;
	void *m_ask_ctx;
	/* THE TYPED CLIENT, sec 1194, which the listing is read through: on a
	 * host's socket it asks in binary (sec 1181), on a line callback by the
	 * verbs as before. */
	fzn_gui_rpc *m_rpc;
	/* Each shared tree's sharer key by the name the chooser holds, from
	 * `list sharer`: the typed client asks a tree by key. */
	QHash<QString, QString> m_sharer_keys;
	std::function<void(const QString &)> m_log;
	std::function<void(const QString &)> m_notice;
	std::function<void(const QString &, const QString &)> m_alarm;

	/* Whose tree: empty is this user's own, else a contact's name. */
	QString m_tree;
	/* The folders open, from the top, and their titles for the location. */
	QStringList m_path;
	QStringList m_path_titles;
	/* The note in the editor, as hex; empty composing nothing. */
	QString m_open;
	/* WHICH OF ITS VERSIONS, where it has two in the list (sec 1987); -1 for
	 * the note as it stands. */
	int m_open_row = -1;
	/* WHAT NAMES THE VERSION READ, sec 2011, kept from when an edit began
	 * however often the note is read again under it, so a save says what
	 * the person saw; empty where the node said none. */
	QByteArray m_seen;
	/* HOW MANY VERSIONS THE OPEN NOTE HAS, as the list last said. */
	int m_open_versions = 0;
	/* The note cut for a move, and its title for saying so. */
	QString m_cut;
	QString m_cut_title;
	bool m_trash = false;
	/* Whether the open note is a checklist, and its items' ticks. */
	bool m_is_list = false;
	/* Whether it is a mail, shown read and never saved (sec 1636). */
	int m_open_type = 0;
	bool m_is_mail = false;
	/* AN ITEM's TYPE, PERSON, EVENT or TASK, its text edited as lines; 0 for none. */
	int m_item_type = 0;
	/* ITS FIELDS AS ROWS, sec 1634: a kind chosen, a type, preferred and a
	 * value a row, over the lines (`m_body`), which stay what a save reads.
	 * `m_lines_shown` while a person asked for the lines instead;
	 * `m_syncing` while one side writes the other. */
	QWidget *m_fields;
	QWidget *m_fields_area;
	QWidget *m_fields_bar;
	QPushButton *m_add_field;
	QPushButton *m_as_lines;
	/* A TASK DONE, or not again, sec 1641. */
	QPushButton *m_task_done;
	/* A MAIL's ATTACHMENTS, sec 1643: chosen, then saved; listed again
	 * only when another note opens, so a refresh keeps the choice. */
	QWidget *m_parts_bar;
	/* Rows shown where what they act on is, sec 1705. */
	QWidget *m_history_bar = nullptr, *m_item_bar = nullptr, *m_share_bar = nullptr;
	QComboBox *m_parts;
	QPushButton *m_save_part;
	QPushButton *m_under;
	QString m_under_note; /* the note last looked under */
	QPushButton *m_import_part;
	QString m_parts_note;
	/* WHEN A CLICK LAST ENTERED A FOLDER, sec 1651: the double click's
	 * activation after it is no second act. */
	qint64 m_entered_at = 0;
	QStringList m_part_names, m_part_types;
	bool m_lines_shown = false;
	bool m_syncing = false;
	/* WHAT THE ROWS STAND FOR: the lines, the note and whether it could be
	 * edited when they were last made or written, so a refresh that
	 * changed none of them leaves a row being typed in -- or one added and
	 * not yet given a value -- alone. */
	QString m_rows_text;
	QString m_rows_note;
	bool m_rows_read_only = false;
	bool rows_stale() const;
	void rows_from_lines();
	void lines_from_rows();
	void add_field_row(int kind, int preferred, const QString &type, const QString &value);
	void show_item_form();
	/* The attachments row for the open note: a mail's listed, else hidden. */
	void show_parts(bool mail);
	/* WHAT LIES UNDER THE NOTE OPEN, sec 1853: pictures an import brought with
	 * it, say. A button, as only a folder is entered by a tap. */
	void show_under(bool note);
	/* The import button named for the chosen part's type, or hidden. */
	void show_import_part();
	/* `add import` of a node-side path into the folder open, a page at a
	 * time, what came and what did not said: import_file's and
	 * import_part's one way in. */
	bool import_node_path(const QString &node_path, const QString &to, class QTemporaryFile *staged = nullptr);
	/* INTO AND OUT OF A FOLDER NAMED, sec 2209, whichever is open: the one that was when a
	 * dialog was put up. "top" for no folder. */
	bool import_file(const QString &path, const QString &to);
	bool export_folder(const QString &path, int format, const QString &folder);
	bool export_files(const QString &dir, const QString &folder, const QString &name);
	QString folder_name() const;
	/* THE LONG WORK, sec 1710: one job at a time, its Stop beside the status. */
	class fzn_long_work *m_work = nullptr;
	class QPushButton *m_stop = nullptr;
	bool m_archived = false;
	/* The open note's flags, as `get note` gave them. */
	unsigned m_flags = 0;
	QList<bool> m_ticks;
	/* Set while a refresh rewrites the tree chooser, so its change is not
	 * taken for somebody picking a tree. */
	bool m_updating = false;
	/* Whether the last request was answered, and what the list held. */
	bool m_answered = true;
	/* A NOTE MADE AND NOT ANSWERED, sec 2027: asking the same again names
	 * the note the node made then. */
	fzn_gui_asked m_unanswered;
	/* The open note's earlier versions, oldest first, and which is shown:
	 * -1 the current. Whether the one shown is a text and here, so it can
	 * be restored. */
	QStringList m_versions;
	/* Each as `list history` gave it, `MS,WRITER,here|pending,TITLE`, for
	 * its day (sec 605). */
	QStringList m_version_items;
	QHash<QString, QString> m_writer_names;
	int m_viewing = -1;
	bool m_version_text = false;

	QComboBox *m_trees;
	QLabel *m_location;
	QLabel *m_status;
	QPushButton *m_up;
	QListWidget *m_list;
	QCheckBox *m_show_trash;
	QCheckBox *m_show_archived;
	QPushButton *m_pin;
	QPushButton *m_archive;
	QLineEdit *m_title;
	/* AN ENTRY's PHOTO, sec 1701, shown above its fields where it has one. */
	QLabel *m_photo;
	/* A NOTE'S LABELS, sec 983: edited as `a, b`, and what was read, so a
	 * save writes them only when they changed. */
	QLineEdit *m_labels;
	QString m_labels_read;
	/* THE TITLE AND TEXT AS READ, and the note all three were read for
	 * (sec 1003): a refresh of that note keeps a field changed since. */
	QString m_title_read;
	QString m_body_read;
	QString m_read_note;
	/* A NOTE NOT YET MADE, sec 1757: the fields hold what is being typed for
	 * it while no note is open, and it waits here while one is. */
	bool m_drafting = false;
	QString m_draft_title, m_draft_body;
	void keep_draft();
	/* KEPT BY THE NODE TOO, sec 1760, so a closed window loses neither it nor
	 * an edit of the open note: that one is saved, as its history keeps what
	 * was there before. */
	class fzn_draft_keeper *m_drafts = nullptr;
	/* AN EDIT OF A NOTE THERE IS, sec 2195, kept by the node under the note's
	 * id until it is saved: the note's it is open at, and what was typed with
	 * the version it is over. */
	class fzn_draft_keeper *m_edits = nullptr;
	QString m_edits_of;
	QString edit_typed() const;
	void edit_back(const QString &kept);
	void save_if_edited();
	/* WHETHER THE OPEN NOTE HOLDS WHAT A SAVE WOULD WRITE (sec 2029). */
	bool edited() const;
	/* ANOTHER NOTE ABOUT TO BE OPENED OVER AN EDIT, sec 2029: the edit saved
	 * first; false, saying why, when it would not save. */
	bool leave_edit();
	/* THE CURSOR BACK ON ITS ITEM in a checklist rewritten (sec 2029): the
	 * line holding `item`, the nearest to `line`, else `line` itself. */
	void keep_item_at(const QStringList &items, const QString &item, int line, int column);
	/* The title typed for it, or `otherwise`; made, it is no draft's. */
	QString draft_title_or(const QString &otherwise);
	/* WHAT THE LISTS WERE LAST READ AT, sec 1006: `get notes`' stamp and the
	 * place, so a timed refresh reads them again only when one moved. */
	quint64 m_shown_stamp = 0;
	/* THE HISTORY LISTED, sec 1205: the stamp and the note it was for. */
	uint64_t m_history_stamp = 0;
	QString m_history_of;
	QString m_shown_key;
	QPlainTextEdit *m_body;
	QPushButton *m_new_note;
	QPushButton *m_new_folder;
	QPushButton *m_new_person;
	QPushButton *m_new_event;
	QPushButton *m_new_task;
	QPushButton *m_save;
	QPushButton *m_trash_button;
	QPushButton *m_restore;
	QPushButton *m_empty;
	QWidget *m_empty_bar;
	QPushButton *m_empty_confirm;
	QWidget *m_folder_row;
	QLineEdit *m_folder_name;
	QPushButton *m_folder_create;
	QPushButton *m_import;
	QPushButton *m_export;
	QPushButton *m_attach;
	QPushButton *m_fetch_file;
	QPushButton *m_save_file;
	/* The open note's file reference, in hex, when it is an attachment. */
	QString m_ref;
	QPushButton *m_new_list;
	QLineEdit *m_item_text;
	QPushButton *m_add_item;
	QPushButton *m_toggle;
	QPushButton *m_remove_item;
	QPushButton *m_change_item;
	QPushButton *m_cut_button;
	QPushButton *m_move_here;
	QComboBox *m_share_to;
	/* WHOM SHARE GIVES TO, by key (sec 2029): `contact HEX` or `group HEX`,
	 * and the name it showed. A refill missing it chooses nobody, so Share
	 * says so rather than giving the note to the first one listed. */
	QString m_share_pick, m_share_pick_name;
	bool m_share_filling = false;
	QComboBox *m_backfill;
	QPushButton *m_share;
	QPushButton *m_unshare;
	QLabel *m_shared_with;
	QLabel *m_warning;
	QComboBox *m_history_day;
	QComboBox *m_history;
	QPushButton *m_restore_version;
	QPushButton *m_keep_version;
};

#endif /* FZN_GUI_NOTEBOOK_VIEW_H */
