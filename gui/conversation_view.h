/*
 * A conversation with one contact, as a widget: fuzznet sec 1126.
 *
 * The lines between this user and a contact, oldest at the top, each with
 * who wrote it and when; a line to write and Send; and the read position,
 * which the node holds and syncs between this user's devices (sec 528), set
 * at the newest line that came in each time the conversation is shown, so
 * reading it here reads it everywhere.
 *
 * A LINE IS UNTRUSTED TEXT, written by somebody else. It is shown in caret
 * form (`fzn_rpc_tty_escape`), since the same widget is drawn on a terminal
 * by qtty, where a raw escape in a line would act on the terminal.
 *
 * A GROUP is opened as `@NAME`: its lines in the order the node gives them
 * (sec 728), each member named by this user's contact for them, or their
 * key's first bytes where they are no contact; its read position is kept
 * by the group's id, which no rename moves (sec 1084).
 *
 * A STICKER LINE IS DRAWN (sec 1145) from the thumbnail the node renders
 * of a pack it holds, wherever Qt reads the format, as the sticker picker
 * draws one; it is said in words until its pack has arrived, and always
 * for Lottie, which wants thorvg. A sticker that came in offers "Keep
 * this sticker pack", which keeps the pack in this user's collection.
 *
 * Through the typed client on the host's ask callback (`rpc_ask.h`), as the
 * contacts and devices views are. NO Q_OBJECT AND THEREFORE NO moc.
 */
#ifndef FZN_GUI_CONVERSATION_VIEW_H
#define FZN_GUI_CONVERSATION_VIEW_H

#include "notebook_view.h"

#include "asked.h"
#include "hidden_file_words.h"

#include <QByteArray>
#include <QElapsedTimer>
#include <QHash>
#include <QList>
#include <QSet>
#include <QString>
#include <QStringList>
#include <QVector>
#include <QWidget>

#include <stdint.h>

#include <functional>

class QListWidgetItem;
class QTimer;

class QLabel;
class qtkit_line_box;
class QListWidget;
class QPushButton;
class QRect;
class QResizeEvent;
struct fzn_gui_rpc;

class fzn_conversation_view : public QWidget {
public:
	fzn_conversation_view(fzn_notebook_view_ask_t ask, void *ask_ctx, QWidget *parent = nullptr);
	~fzn_conversation_view() override;

	/* The contact whose conversation this shows, by its name, or a group
	 * as `@NAME`, and then `refresh`. Whether the node answered. */
	bool open(const QString &contact);
	bool refresh();

	/* WHAT A PERSON DOES, public because a headless test cannot click. */
	/* A LONG ONE goes as several lines (sec 1775), and Shift+Return makes a new
	 * line in one. */
	void set_text(const QString &text);
	bool send();
	/* A FILE A LINE NAMES (sec 1130): choose the line (counted from 0, oldest
	 * first), ask for the file -- it arrives in the background, from
	 * whoever holds it -- and save it once whole. Saving with no path asks
	 * where, offering the sender's name for it. */
	void select_line(int row);
	bool fetch();
	bool save_to(const QString &path);
	/* OLDER LINES, a page more each time (sec 1140), and A FILE SENT: stored
	 * here, private, and sent as a line, which grants it to the
	 * conversation. `send_file` with no path asks which. */
	bool show_older();
	/* LINE `id` SHOWN AND CHOSEN, sec 1528 -- a search hit's: paged back a
	 * page at a time while older lines remain, as far as
	 * FZN_SHOW_LINE_PAGES pages; centred, and the place kept there. False,
	 * and said, when it is not in the conversation. WHAT IT WAS FOUND BY,
	 * `looked_for`, is marked in it until another is shown, sec 2154. */
	bool show_line(const QByteArray &id, const QString &looked_for = QString());
	/* WHAT STANDS OVER A LINE, sec 2154: the day, over the first of each; and
	 * "3 new lines" over the first that was unread as the conversation was
	 * opened, or that came while nobody was looking -- opened there where they
	 * are more than the end of it shows. It stays until this user answers, or
	 * opens another. Row `row`'s, each a word of its own; empty for most. */
	QStringList over_line(int row) const;
	/* WHAT WAS SAID HERE, FOUND, sec 2143: the row to type in opened over the
	 * lines, as Find and Ctrl+F open it, and what it is (`find_lines.h`). */
	void find_open();
	class fzn_find_lines *finding() const { return m_find; }
	/* WHO HAS READ A LINE and who reacted, sec 2157, as its menu opened it. */
	class fzn_line_people *people_of_line() const { return m_line_people; }
	/* A POLL, sec 2272: the page where the line `id` is answered, the one where a poll is
	 * asked, and a vote, `choices` a bit for each answer and 0 to take it back. */
	class fzn_poll_votes *poll_page() const { return m_poll; }
	class fzn_poll_ask *poll_ask_page() const { return m_poll_ask; }
	bool open_poll(const QByteArray &id);
	void write_poll();
	/* ONE CONTACT INTRODUCED TO ANOTHER, sec 2284: the page where somebody is chosen to be
	 * introduced to whom this conversation is with, and the one where who the line `id`
	 * introduces is asked to be a contact. Neither in a group. */
	class fzn_meet_pick *introduce_page() const { return m_meet_pick; }
	class fzn_meet_ask *meet_page() const { return m_meet_ask; }
	void write_introduction();
	bool open_meet(const QByteArray &id);
	bool vote(const QByteArray &id, uint32_t choices);
	bool send_file(const QString &path);
	/* FILES CHOSEN AND NOT SENT YET, sec 2290: what Send sends next, what is written then
	 * going with the first of them as one line. Kept for the conversation they were chosen
	 * in, as its draft is, until sent or removed. What is dropped or pasted, chosen with
	 * "Choose a file" or taken with "Take a photo" comes here; the calls a host makes
	 * (send_file, send_files_to, take_photo) send at once, as they did. */
	bool stage_files(const QStringList &paths);
	QStringList staged();
	QString staged_said() const;
	void unstage();
	/* ONE OF THEM TAKEN OUT, sec 2320, and the others left; false for a path that is not staged. */
	bool unstage(const QString &path);
	/* WHAT ANOTHER PROGRAM SHARED, for `conversation`, which is opened where it is not (sec 2320):
	 * the files staged and the words put in the box after what is written there. Nothing is sent
	 * until the person presses Send. `over`, where given, is called with each file once nothing
	 * here needs it -- sent, taken out, or the view gone, and in every conversation it was shared
	 * to here -- for a host that made copies for the share to remove them. A copy is one view's:
	 * shared to two views it is two copies. It may be called as the view is destroyed, so it uses what it is
	 * given and nothing of the host's windows. False where there is nothing to prepare. */
	bool share_in(const QString &conversation, const QStringList &files, const QString &words,
	              std::function<void(const QString &path)> over = nullptr);
	/* A PICTURE STAGED CHANGED BEFORE IT GOES, sec 2302: cut, turned or covered on a page in the
	 * lines' place, opened by its path. What goes instead is a new file of what is left of it.
	 * While the page is open Send sends nothing. False for a path that is not staged. */
	bool edit_staged(const QString &path);
	class fzn_picture_edit *picture_page() const { return m_picture_edit; }
	class fzn_staged_bar *staged_row() const { return m_staged_bar; }
	/* THE CALLS A HOST'S WINDOW MAKES, sec 1529 (fuzzypickles' Files page
	 * and share-in): a line or a file sent to any conversation, NAME or
	 * @GROUP, open here or not -- in reply only to the open one's reply;
	 * a file the view did not draw, by its whole reference, saved to
	 * `where` now or when it lands; and which conversation is open. */
	bool send_text_to(const QString &conversation, const QString &text);
	bool send_file_to(QString conversation, const QString &path);
	/* A PHOTO FROM THE CAMERA, the host's (fuzzypickles' Android walk, item
	 * 7): a phone's own camera takes one where this view cannot. `take` is
	 * handed where to give the photo's path, empty for none taken; given,
	 * File asks whether a photo or a file. take_photo() asks it, and sends
	 * what comes to the conversation open at the ask. Whether it asked. */
	void on_take_photo(std::function<void(std::function<void(const QString &path)> taken)> take);
	bool take_photo();
	/* WHAT WAITS TO BE SENT, sec 2089: a photo taken or a recording made
	 * while another file was being sent (sec 2071), oldest first, each as
	 * the conversation it goes to (NAME or @GROUP) and the file's path --
	 * so a host shows it, or holds its window open, without guessing.
	 * `told` is called each time one is added or goes. */
	QList<QPair<QString, QString>> waiting() const;
	void on_waiting_changed(std::function<void()> told);
	/* A FILE NOT TO BE HAD, sec 2089 -- one whose name holds a sign that
	 * hides (sec 2071): its line says "a file, not to be had: its name holds
	 * signs that do not show" unless the host gives its own words here, from
	 * the name with each such sign written as `<U+XXXX>` and the size
	 * claimed; empty words keep fuzznet's. One refused for anything else,
	 * its scheme and two key fields whole (sec 2094), says "a file, not to
	 * be had: what it says of the file cannot be read", the host told
	 * FZN_HIDDEN_FILE_UNREADABLE with no name or size. Read when the lines
	 * are next drawn (`open`, `refresh`). */
	void set_hidden_file_words(fzn_hidden_file_words_t words);
	bool save_file(const QByteArray &ref, const QString &where);
	/* A FILE OPENED OR SHARED BY ANOTHER PROGRAM, sec 1991 -- "Open" and
	 * "Share with an app..." in a file line's menu, and a host's Files page
	 * by the whole reference: got where it is not here whole, a copy written
	 * private in this view's folder, and handed to the host's way
	 * (`open_way.h`) -- the desktop's opener for Open where the host gave
	 * none. `how` FZN_OPEN_VIEW or FZN_OPEN_SHARE. Whether it was begun. */
	bool open_file(const QByteArray &ref, int how);
	/* THE CONVERSATION OPEN WRITTEN OUT AS TEXT, sec 1991, for a host's
	 * window menu: to `path`, or where the person chooses when it is empty.
	 * Whether it was written; what was, said. */
	bool export_to(const QString &path);
	/* LONG WORK RUNNING here (sec 1710) -- a save, a part at a time -- and
	 * stopping it. A save is begun and said when it ends. */
	bool working() const;
	void stop();
	QString current_conversation() const;
	/* THE OPEN GROUP UNDER ANOTHER NAME, sec 2142: an admin renamed it, so
	 * what was `from` is `to` now, both `@NAME`. The view goes on with it;
	 * the host is told, to name it so too. */
	void on_renamed(std::function<void(const QString &from, const QString &to)> renamed)
	{
		m_renamed = std::move(renamed);
	}
	bool current_is_group() const;
	/* A LINE OPENED WHERE IT IS, sec 1242 -- tapped, or activated: a file
	 * fetched if it is not here whole, saved if it is (where `save_path`
	 * says, or where the person chooses). Whether anything was done. */
	bool open_line(int row, const QString &save_path = QString());
	/* THE STICKER PICKER IN THE CONVERSATION, sec 1243: shown below the
	 * line being written by the button beside Send, and a sticker chosen
	 * there sent as a line -- the words being written kept. */
	void show_stickers(bool on);
	bool stickers_shown() const;
	bool send_sticker(const QString &ref);
	/* A STICKER THAT CAME IN, on the chosen line: its pack kept. */
	bool keep_pack();
	/* STICKERS FOR THE LINE BEING TYPED, sec 1272: a row above it of the
	 * kept stickers that fit what is typed so far, asked a quarter second
	 * after the typing stops, hidden when none fits. One chosen is sent in
	 * place of the words, as LINE does. `suggest_now` asks at once;
	 * `suggested` is each one's description, best first. */
	void suggest_now();
	QStringList suggested() const;
	bool send_suggested(int i);
	/* A REPLY, sec 1282: the line with id `id` (16 bytes) answered by the
	 * next line sent, as "Reply" on a chosen line does; an empty id, or a
	 * line sent, ends it. `replying` says to which line, empty for none. */
	void reply_to(const QByteArray &id);
	QByteArray replying() const;
	/* WHAT THE REPLY BAR SAYS, sec 1527: "Replying to WHO: words", empty
	 * and hidden when no reply is under way; its Cancel lets the reply go. */
	QString reply_bar() const;
	/* A REACTION, sec 1282: `reaction` on the line with id `id`, sent as
	 * a line the other end folds under it; an empty one takes this user's
	 * back. What "React" on a chosen line sends, one of `reactions()`. */
	bool react(const QByteArray &id, const QString &reaction);
	/* THIS USER'S LINE `id` TAKEN BACK, sec 1284, as "Unsend" on a chosen
	 * line of its own does: the node holds the hour and the setting. */
	bool unsend(const QByteArray &id);
	/* A LINE KEPT, sec 2185, `on` false for no longer, as "Keep" and "Keep no more" in its
	 * menu do: past every rule and every clear, on this user's devices alone. `fzn_kept_view`
	 * lists them all. */
	bool keep(const QByteArray &id, bool came, bool on);
	/* SENT AT A TIME CHOSEN, sec 2186: what is sent next -- a line, a file, a sticker, a voice
	 * message -- waits until `at_ms`, a strip over the box saying so until it is sent or let
	 * go, as Google Messages has it; 0 for at once again. Asked for by "Later", by holding
	 * Send, or in File's menu on a phone. What waits is said under the lines and opened there
	 * (`later_lines.h`); `later_bar` is what the strip over the box says, empty for none. */
	void send_at(qint64 at_ms);
	QString later_bar() const;
	class fzn_later_lines *later() const { return m_later; }
	class fzn_later_when *later_when() const { return m_later_when; }
	bool can_send_later() const { return m_can_later; }
	void ask_when(QWidget *by);
	/* A LINE DELETED FOR THIS USER ALONE, sec 2158, as "Delete for me" on a chosen line
	 * does after its question: on every device of theirs, the other side keeping theirs. */
	bool delete_for_me(const QByteArray &id, bool came);
	/* THE CONVERSATION'S LINES GO FROM THIS USER'S DEVICES `seconds` after they are
	 * written, from now on, sec 2160; 0 keeps them. The other side is told. */
	bool fade(uint32_t seconds);
	/* THE LINE `id` AT THE TOP for everybody in the conversation, sec 2277, or none any more
	 * where it is empty; and what stands there, empty for none. */
	bool pin(const QByteArray &id);
	QString pinned() const;
	/* NOT FROM ME, sec 2062: line `id`, sent in this user's name from a device they took out and
	 * told back, which the contact -- or each member of the group who is a contact -- is asked
	 * to mark as not theirs, as "Not from me" on such a line does. */
	bool disown(const QByteArray &id);
	/* THIS USER'S LINE `id` CHANGED, sec 1783, as "Edit" on a chosen line of
	 * its own does: its words put in the box, and the next send is the
	 * edit; a reply or Cancel ends it. Within a day of sending, a plain line
	 * only. `editing` says which line, empty for none. */
	bool edit_line(const QByteArray &id);
	QByteArray editing() const;
	static QStringList reactions();
	/* ONE MENU FOR A LINE, sec 1530, opened by a right-click or a long
	 * press through the host's hook (sec 1511): everything that line
	 * allows -- its file saved or got, its sticker's pack kept, a reply,
	 * each reaction, a reaction taken back, and this user's own recent
	 * line taken back. What row `row` offers, and one of them done. */
	QStringList line_actions(int row);
	/* SEVERAL LINES AT ONCE, sec 2274, as "Choose several" in a line's menu begins with line
	 * `row`: each line then has a box, a tap ticks it, and the bar under the lines
	 * (`several_lines.h`) copies, sends on or deletes for this user all that are ticked. Opening
	 * another conversation ends it, and a line that goes is no longer among them.
	 * `several_words` is what Copy puts on the clipboard: who said each, and when. */
	void choose_several(int row);
	void choose_no_more();
	bool tick(int row);
	QList<int> ticked() const;
	QString several_words() const;
	bool delete_several();
	class fzn_several_bar *several() const { return m_several; }
	class fzn_pin_bar *pin_bar() const { return m_pin; }
	/* THE CALL OF THIS CONVERSATION that goes on without this user, sec 2350, with Join. */
	class fzn_call_going *call_going() const { return m_going; }
	bool line_act(int row, const QString &action);
	/* A LINE COPIED, AND SENT ON, sec 1765: its words alone to the clipboard,
	 * and the line itself -- words, a sticker, a file this host has whole -- to
	 * another conversation, without what it answered, which those there never
	 * saw. `forward_to` is where it may go: every contact by name, then every
	 * group as `@NAME`, less the one shown. A LINK in its words is opened by the
	 * host's `open`, or by the desktop; only http and https, and the menu says
	 * whose it is, as the words around one need not. */
	QString line_words(int row) const;
	QStringList forward_to();
	/* THE PAGE WHERE THEY ARE CHOSEN, sec 2291, which "Forward" opens of one line or of all
	 * ticked: several conversations at once, and what came of each said. */
	class fzn_send_on *send_on_page() const { return m_send_on; }
	/* THE FILES OF THE OPEN CONVERSATION that are kept here, and let go of here, sec 2301. */
	void show_space();
	class fzn_space_view *space_page() const { return m_space; }
	bool sending_on() const;
	bool forward(int row, const QString &conversation, const QByteArray &key = QByteArray());
	QString line_link(int row) const;
	void on_open_link(std::function<bool(const QString &url)> open);
	/* A FILE SAVED, OPENED OR SHOWN IN ITS FOLDER (fuzzypickles' media walk,
	 * item 5, sec 1998): "Saved ..." offers Open, and Show in folder where
	 * it is a path on this machine; the host's `open` does it (`folder` for
	 * the folder), or the desktop's handler. Whether it was done. */
	void on_open_file(std::function<bool(const QString &path, bool folder)> open);
	bool open_saved(const QString &where, bool folder);
	/* WHICH FILES TO SEND, the host's own picker where it has one; the
	 * desktop's dialog otherwise, which takes several at once (item 8). */
	void on_pick_files(std::function<QStringList()> pick);
	/* SEVERAL FILES SENT, one after another, to `conversation`: what came of
	 * each said once the last has gone, "2 of 3 sent; x.pdf could not be
	 * sent: WHY", with Send again for those not sent (sec 2036). */
	bool send_files_to(const QString &conversation, QStringList paths);
	/* WHAT THIS VIEW MADE TO SEND AND HAS NOT SENT -- a voice message, a
	 * picture pasted -- kept, and offered again, until sent or let go
	 * (sec 2036). For a test. */
	QStringList kept_files() const { return m_kept.keys(); }
	/* A FILE ON ITS WAY, sec 1998 (item 4): the notice it stands in says how
	 * much is here, "nothing more for N minutes" where it stands still, why
	 * it stopped where the node says, and "X is here" with Save once whole.
	 * Looked at on the watch's tick; whether the notice changed. */
	bool follow_arriving();
	/* THE NOTICE'S SECOND ACTION, as offered() and take_offer() its first. */
	QString offered_second() const;
	bool take_second_offer();

	/* FILES OR A PICTURE DROPPED on the conversation, or pasted into its line,
	 * sec 1774: staged by name, and sent one after another when the person
	 * says so (sec 2290). False for what holds neither, which is
	 * the line's own -- words dropped or pasted go into it as ever. */
	bool offer_dropped(const class QMimeData *what);
	/* A VIDEO OR A TUNE ON A LINE, sec 1774, played by the host -- its player,
	 * given the file's root and name, as the library's `on_play` -- where the
	 * file is here whole: by a tap, or "Play" in the menu. Unset, such a line is
	 * a file like any other. */
	void on_play(std::function<void(const QByteArray &root, const QString &name)> play);
	bool play_line(int row);

	/* A VOICE MESSAGE, sec 1768: "Voice" records one, offered where this device
	 * can; Send then sends it, and "Discard" lets it go. One on a line is played
	 * when tapped, and fetched as a small picture is. `voice` is its recorder
	 * and player, for a host to stop -- a call coming in -- and a test to feed. */
	bool record_voice();
	bool send_voice();
	void discard_voice();
	/* PLAYED, or held and gone on with where it is the one that plays (sec 2321). The next
	 * that came after it, where it was not heard in this window, plays when it ends. */
	bool play_voice(int row);
	class fzn_voice_message *voice() const { return m_voice; }
	/* WHAT SHOWS IT while it plays: where it is, how fast, Pause and Stop. A host that
	 * keeps the speed over its starts reads and sets `voice()->speed()`. */
	class fzn_voice_strip *voice_strip() const { return m_strip; }

	/* A PICTURE SEEN, sec 1767: a file whose name and first bytes are a
	 * picture's is drawn on its line once it is here whole; one a contact sent,
	 * of at most FZN_PICTURE_FETCH_MAX, is fetched as its conversation is open,
	 * unless `message/pictures` is off. Tapped, it is shown as large as the
	 * view under its name, Save and Back (sec 1999), until pressed again,
	 * Back, Escape, or `close_picture` -- a phone's Back, which is the host's.
	 * `pictured` is whether a row's is drawn. One too large to draw, damaged,
	 * or moving says so after its line's words; a moving one plays shown
	 * large (`picture_moving`). `save_shown_picture` saves the one shown, at
	 * `path`, or where the person chooses where it is empty. */
	bool show_picture(int row);
	bool picture_shown() const;
	bool picture_moving() const;
	bool save_shown_picture(const QString &path);
	void close_picture();
	bool pictured(int row) const;

	/* The clock, seconds since 1970, for the times shown; 0 reads the
	 * system's. */
	void set_now(uint32_t utc_s);
	/* WHAT A LINE'S STATE IS SAID AS, after it: " (delivered)", " (read)",
	 * a group's " (read by 3)" (sec 1273) -- nothing for one that came in.
	 * `state` an fzn_rpc_line_state_t. */
	static QString state_said(bool outgoing, unsigned state, unsigned read_by);

	/* WHAT IS ON SCREEN: each line as shown, oldest first; the line being
	 * written; the status line. */
	QStringList lines() const;
	/* Whether line `row` is drawn as a picture. */
	bool drawn(int row) const;
	/* Whether the chosen line's sticker is playing (sec 1300). */
	bool playing() const;
	/* Whether a pop-up sticker is shown across the log (sec 1302). */
	bool popped() const;
	/* Whether an effect sticker plays behind the log's lines (sec 1315). */
	bool effected() const;

	/* THE HOST'S PLAYER FOR A STICKER'S SOUND (sec 1301), given the file it
	 * was written to; unset, no sound is fetched. */
	void on_sound(std::function<void(const QString &path)> play);
	/* EVERY ACT'S OUTCOME, as its notice says it, told the host for its
	 * log (sec 1533): a send refused, a file saved, a reply ended. */
	void on_log(std::function<void(const QString &line)> log);
	/* WHETHER THE LINES SHOWN MAY BE MARKED READ NOW, sec 1518: asked at
	 * each refresh, so a host marks read only what a person can see -- its
	 * window in front, this view showing. Unset, every refresh marks. */
	void mark_read_when(std::function<bool()> may);
	/* NEW LINES SHOWN AS THEY ARRIVE, sec 1522: while the view is shown it
	 * asks the node for the open conversation's newest line and its calls
	 * every `ms` (2000 unless set; 0 stops it) and refreshes when that line,
	 * or its state, or a call changed -- so a host that never polls still
	 * shows them, and a reader at the end sees them without scrolling (sec
	 * 1518). A host subscribed to fuzznetd's events calls `message_event`
	 * with an event's NAME, and the view looks at once -- and reads the lines
	 * again where it names the open group, whose members' readings move no
	 * line (sec 2046). */
	void set_watch_ms(int ms);
	/* THE TITLE, "With NAME", hidden where the host's own page already names
	 * the conversation -- on a phone it said the page's title again
	 * (fuzzypickles' walk, 20261224T0251Z). Shown unless set. */
	void set_title_shown(bool shown);
	/* SINCE WHEN whom it is with is checked, sec 2410, for a host that shows the title itself: 0 for
	 * not, for a group, and while none is open. */
	quint64 checked_s() const { return m_checked_s; }
	void message_event(const QString &name);
	/* TYPING, sec 1785: a host subscribed to fuzznetd's events calls this on
	 * `event typing NAME`, and the view looks at once; the watch looks too.
	 * Whom the view shows typing to this user now -- the open conversation's
	 * contact or nobody -- and whether this user's typing is being told. */
	void typing_event(const QString &name);
	/* A PERSON'S PICTURE CHANGED, sec 2225: a host subscribed to fuzznetd's events calls this
	 * on `event picture WHOSE`; without it the view looks again as it refreshes, at most each
	 * half minute. The pictures are asked for in binary, which a test answers. */
	void picture_event(const QString &whose);
	void answer_binary(int (*answer)(void *ctx, const uint8_t *msg, size_t len, uint8_t *reply, size_t reply_cap,
	                                 size_t *reply_len),
	                   void *ctx);
	/* THE SAME for what the window itself asks, as which line is pinned (sec 2277). */
	void answer_binary_here(int (*answer)(void *ctx, const uint8_t *msg, size_t len, uint8_t *reply, size_t reply_cap,
	                                      size_t *reply_len),
	                        void *ctx);
	/* THEIR PICTURE, or their initial, `px` across: for a host whose own page names the
	 * conversation in place of the title, told by `on_face` when it is another. Null for a
	 * group and where none is open. */
	class QPixmap face(int px);
	void on_face(std::function<void()> changed);
	bool look_typing();
	QString typing_shown() const;
	bool typing_told() const { return m_typing_on; }
	/* Look now: whether the newest line changed, and the view was
	 * refreshed for it. */
	bool watch_now();
	/* A FILE ASKED FOR BY OPENING IT, written where it was asked when it
	 * lands, sec 1526: looked at on the watch's tick, shown or not. How
	 * many are waiting, and a look now: how many were written. */
	int pending_saves() const;
	/* `within_ms`: those asked about in this time and at least one, the rest at the next
	 * look; -1 for all. */
	int land_pending(int within_ms = -1);
	/* A STICKER WHOSE PACK HAS NOT COME, drawn when it lands (sec 1534):
	 * looked for again on the watch's tick while shown, for a minute from
	 * its first miss (sec 1563), then left as its words. How many were
	 * drawn by this look. */
	int redraw_waiting();
	/* HOW LONG A STICKER'S ART IS LOOKED FOR before it is left as its words
	 * (sec 1563), a minute unless set -- a test sets it short. */
	void set_art_wait_ms(int ms);
	/* TOUCH, BY THE HOST'S WORD, sec 1535: 1 finger-sized targets and
	 * bubbles, 0 neither, -1 (the default) by the view's width -- as the
	 * conversations list's set_layout. A tablet a host knows is touched
	 * is wide, and a desktop window narrow is clicked. */
	void set_touch(int on);
	/* THE PICKER'S "ADD STICKER PACKS" HANDED TO THE HOST, through this
	 * view (sec 1541): its picker is its own. */
	void on_add_packs(std::function<void()> add);
	/* A LINE'S MENU, opened at `at` in the lines' viewport -- a right-click
	 * or a held press (sec 1541). Whether one opened. */
	bool open_line_menu(const QPoint &at);
	/* A STICKER'S WORDS WRITTEN IN THE COMPOSER, sec 1536: what the
	 * picker hands over for a sticker that takes words. The line being
	 * written becomes its words, held to `limit`, with a bar saying so and
	 * a Cancel; Send sends the sticker with them, in reply where one is
	 * under way. Whether a sticker is waiting for its words. */
	void ask_sticker_words(const QByteArray &pack, quint64 id, int limit, const QString &what);
	bool sticker_waits_for_words() const;
	/* SEAMS A HOST'S SUITE ASKS, sec 1537: whether row `row`, this user's
	 * own, may still be taken back; and how many stickers are still
	 * waiting for their pack's art. */
	bool can_unsend_row(int row);
	int waiting_for_packs() const;
	/* BUBBLES ON A PHONE, sec 1241: whether the lines are drawn so, and
	 * where line `row`'s bubble is, in the list's own coordinates --
	 * this user's at the right, everyone else's at the left. */
	bool bubbles() const;
	/* THE LINE BEING WRITTEN ON A ROW OF ITS OWN, its buttons below: a
	 * phone's layout (sec 1705). */
	bool write_row_alone() const;
	QRect bubble_rect(int row) const;
	QString text() const;
	QString status() const;
	/* THE NOTICE'S ONE ACTION, sec 1253: its words, empty for none, and
	 * taking it as the button does. A line chosen offers what fits it --
	 * a file got or saved, a sticker's pack kept. */
	QString offered() const;
	bool take_offer();
	/* LINES THAT CAME BELOW A READER SCROLLED UP, sec 1518: what the button
	 * under the lines says of them, empty when it is not shown. */
	QString below() const;
	/* THE WAY TO WHERE THIS USER IS NAMED, sec 2156, as its button says it,
	 * empty while it is away; and taken, to the oldest not yet come to. */
	QString named() const;
	bool show_named();

protected:
	/* UNDER 400 PIXELS, bubbles; wider, the log (sec 1241). */
	void resizeEvent(QResizeEvent *event) override;
	void dragEnterEvent(class QDragEnterEvent *event) override;
	void dropEvent(class QDropEvent *event) override;

private:
	void draw_stickers();
	bool send_line(const QByteArray &text);
	bool refresh_lines();
	void merge_calls(bool full, uint32_t now);
	void merge_calls_between(int rows, uint32_t now);
	void offer_for(class QListWidgetItem *item);
	/* THE LINE CHOSEN, by its text, kept across a refresh (sec 1253). */
	QString m_chosen;
	/* THE LINE THE NEXT ONE SENT ANSWERS, by its id, sec 1282. */
	QByteArray m_reply_to;
	/* THE LINE OF ONE'S OWN THE NEXT SEND CHANGES, by its id, sec 1783. */
	QByteArray m_edit_of;
	QString m_edit_was; /* and its words before */
	bool may_edit(const class QListWidgetItem *item) const;
	bool m_refreshing = false;
	class bubble_delegate *m_bubbles;
	class fzn_sticker_picker_view *m_picker;
	QPushButton *m_stickers;
	class QListWidget *m_suggest;
	class QTimer *m_suggest_soon;

	struct fzn_gui_rpc *m_rpc;
	int sticker_box(const QByteArray &pack, qulonglong id, struct fzn_sticker_entry *out);
	void play(QListWidgetItem *item);
	void play_on(QListWidgetItem *item);
	void rest();
	void play_frame();
	void sound(QListWidgetItem *item);
	void pop(QListWidgetItem *item);
	void unpop();
	void pop_frame();
	bool eventFilter(QObject *watched, QEvent *event) override;
	class QLabel *m_popup = nullptr;
	QTimer *m_pop = nullptr;
	std::function<void(const QString &)> m_sound;
	std::function<bool()> m_may_mark;
	QTimer *m_watch = nullptr;
	class QWidget *m_reply_row = nullptr;
	QLabel *m_reply_said = nullptr;
	class QPushButton *m_reply_cancel = nullptr;
	class QPushButton *m_words_cancel = nullptr;
	/* `text` as the reply when one is under way (sec 1527): one send for
	 * typed words, a sticker and a suggestion alike. */
	bool send_as_reply(const QByteArray &text);
	/* THE ROW A LINE IS AT NOW, after a menu was open: -1 where it, or the
	 * conversation, is another by then. */
	int row_still(const QString &key, const QString &conversation) const;
	bool send_words(const QString &words, bool from_box = true);
	bool send_line_to(const QString &conversation, const QByteArray &text, const QByteArray &key = QByteArray());
	/* A LINE SENT AND NOT ANSWERED, sec 2027: a second Enter sends it under
	 * the same id, and the node files it once. */
	fzn_gui_asked m_unanswered;
	/* Whether `item`, this user's own, may still be taken back here. */
	bool may_unsend(const QListWidgetItem *item);
	struct pending_save {
		QByteArray ref;
		QString where;
		qint64 asked_at; /* seconds: a wait is let go, said, after a day */
		int how;         /* 0 a save; FZN_OPEN_* a copy to hand on (sec 1991) */
	};
	QVector<pending_save> m_pending;
	int m_pending_turn = 0;
	bool save_ref(const QByteArray &ref, const QString &where, int how = 0);
	bool refused_open(const QByteArray &ref, const QString &path);
	void hand_on(const QByteArray &ref, int how, const QString &path);
	/* THE COPIES HANDED ON, sec 1991: the view's own, gone with it. */
	class QTemporaryDir *m_copies = nullptr;
	/* SAVES WHILE THE PERSON GOES ON, sec 1710. */
	struct saving;
	saving *m_saving = nullptr;
	class fzn_long_work *m_work = nullptr;
	/* A FILE BEING SENT, sec 1710: its own job, beside the saves. */
	class fzn_long_work *m_sending = nullptr;
	/* THE LINE TYPED AND NOT SENT, each conversation's its own, sec 1760. */
	class fzn_draft_keeper *m_drafts = nullptr;
	/* A PHONE HELD SIDEWAYS, sec 1762: so little height that the title and the
	 * suggested stickers give way to the lines and the one being written. */
	bool m_low = false;
	bool m_title_shown = true;
	std::function<bool(const QString &)> m_open_link;
	std::function<bool(const QString &, bool)> m_open_file;
	std::function<QStringList()> m_pick_files;
	/* THE FILE THE NOTICE FOLLOWS while it arrives, sec 1998: its reference,
	 * where it is saved once whole (empty: offered then), and the words the
	 * notice was last given for it -- other words there, and it is let go. */
	struct following {
		QByteArray ref;
		QString where;
		QString said;
	} m_following;
	/* HOW MUCH OF EACH FILE WAS HERE when it last grew, and when (seconds). */
	QHash<QByteArray, QPair<quint64, qint64>> m_arrival;
	QString arriving_words(const QByteArray &ref, const struct fzn_rpc_blob_status_resp &st, const QString &where,
	                       bool *stuck);
	void follow(const QByteArray &ref, const QString &where, const QString &said);
	void offer_saved(const QString &text, const QString &where);
	class fzn_voice_message *m_voice = nullptr;
	void say_voice_trouble();
	bool voice_here(int row) const;
	int voice_row() const;
	bool voice_on(int row) const;
	bool begin_voice(int row, bool asked);
	bool voice_gone(const QByteArray &ref);
	void play_next();
	class fzn_voice_strip *m_strip = nullptr;
	QByteArray m_playing_line;       /* whose message plays or is held */
	qulonglong m_playing_at = 0;     /* and when that was written */
	QSet<QByteArray> m_heard_lines;  /* begun in this window */
	/* THOSE LISTENED TO ON ANY OF THIS USER'S DEVICES, sec 2360, by their ids: once heard is
	 * always heard, so only the others are asked about. `m_heard_told` the one just said. */
	QSet<QByteArray> m_lines_heard;
	QByteArray m_heard_told;
	bool m_says_heard = false; /* the node keeps which were */
	void read_heard(int from);
	void heard_so_far();
	void say_heard();
	int m_tapped_row = -1;
	std::function<void(std::function<void(const QString &)>)> m_take_photo;
	qint64 m_tapped_at = 0;
	QPushButton *m_record = nullptr;
	QString m_line_hint;
	bool m_records = false; /* this device can record */
	bool m_records_waits = false; /* whether it can is not known yet, sec 2208 */
	void look_records();
	void voice_changed();
	void voice_controls();
	std::function<void(const QByteArray &, const QString &)> m_play_file;
	/* WHAT THIS VIEW MADE TO SEND -- a voice message recorded, a picture
	 * pasted -- by its path, each in a directory of its own, kept until it
	 * is sent or let go (sec 2036). */
	QHash<QString, class QTemporaryDir *> m_kept;
	QString keep_file(const QString &name);
	void let_go(const QString &path);
	QStringList m_to_send;
	QString m_to_send_to;
	/* SEVERAL SENT ONE AFTER ANOTHER, and what came of each (sec 2036). */
	struct sending_batch {
		int total = 0, sent = 0;
		QStringList failed;         /* "name could not be sent: why" */
		QStringList again;          /* the paths of those, to send again */
	} m_batch;
	bool m_from_batch = false;
	/* MADE HERE WHILE ANOTHER FILE WENT -- a photo, a recording -- each
	 * with its conversation, sent in turn after it (sec 2071). */
	QList<QPair<QString, QString>> m_waiting;
	std::function<void()> m_waiting_told;
	fzn_hidden_file_words_t m_hidden_file_words;
	bool m_waiting_look = false;
	bool send_after(const QString &conversation, const QString &path);
	/* WHAT IS STAGED, by whose conversation it is for; and the words each file being sent
	 * goes with, as sent and as written, by conversation and path, until it has gone. */
	QHash<QByteArray, QStringList> m_staged;
	/* THE SAME AS THE NODE KEEPS THEM, sec 2320, for every window of this user: what it was last
	 * known to hold, by conversation, which says what another window has added or taken out since;
	 * and the conversations whose list it has not had, tried again on a clock. What was kept and
	 * is here no more is said as the conversation opens. */
	QHash<QByteArray, QStringList> m_staged_base;
	QSet<QByteArray> m_staged_unkept;
	class QTimer *m_staged_again = nullptr;
	class fzn_staged_hold *m_staged_hold = nullptr; /* what this view made goes with it */
	QStringList m_staged_gone;
	bool sync_staged(const QByteArray &who, bool saying = false);
	void sync_unkept();
	void say_staged_gone();
	void set_staged(const QByteArray &who, const QStringList &paths);
	/* A HOST'S COPIES, by path, and what to call when one is over: once no conversation has it
	 * staged and none is still to be sent it, `m_tries` by conversation and path. */
	QHash<QString, std::function<void(const QString &)>> m_lent;
	QSet<QPair<QString, QString>> m_tries;
	bool still_wanted(const QString &path) const;
	QHash<QString, QPair<QByteArray, QString>> m_captions;
	class fzn_staged_bar *m_staged_bar = nullptr;
	QByteArray m_change_file; /* the file whose words are being changed */
	class fzn_picture_edit *m_picture_edit = nullptr;
	/* WHAT A CHANGED PICTURE WAS MADE OF, by its own path: the picture as it was chosen, and the
	 * steps, so that it can be opened again with them still to be undone (sec 2302). */
	struct changed_picture {
		QString from;
		QVector<struct fzn_picture_steps> steps;
	};
	QHash<QString, changed_picture> m_changed;
	QString m_editing; /* the one staged whose page is open */
	QString m_edit_first; /* what Send answered while it was, which goes with the page */
	void picture_changed(const QVector<struct fzn_picture_steps> &steps, struct fzn_picture_made *made);
	void close_picture_edit();
	void show_staged();
	bool stage_for(const QByteArray &who, const QString &named, const QStringList &paths);
	bool send_staged();
	bool put_back(const QString &conversation, const QString &path, const QString &why);
	bool words_for_file(QByteArray *out);
	void line_sent();
	QStringList picked_files();
	void choose_files();
	bool photo_for(bool stage);
	QString brief_of(const class QListWidgetItem *item) const;
	bool send_one_file(const QString &conversation, const QString &path);
	bool begin_files(const QString &conversation, const QStringList &paths);
	/* WHOM EACH FILE STILL TO GO IS FOR, by its path: the name it was chosen for, and
	 * whose key that was then. It goes to them, whoever has the name when its turn comes. */
	QHash<QString, QPair<QString, QByteArray>> m_meant;
	QByteArray whose(const QString &conversation);
	void mean(const QString &conversation, const QByteArray &key, const QStringList &paths);
	void send_waiting();
	void begin_batch(const QString &conversation, const QStringList &paths);
	void send_next_file();
	void sent_one(const QString &conversation, const QString &from, const QString &name, const QString &why,
	              const QString &said, bool batch);
	void offer_again(const QString &conversation, const QString &text, const QStringList &paths);
	bool playable(int row);
	bool play_chosen();
	struct pictures;
	pictures *m_pictures = nullptr;
	QWidget *m_large_box = nullptr;
	QString m_damaged_sent; /* a damaged picture the person said to send */
	QSet<QString> m_damaged_told; /* those of several told to be, which go if sent again */
	QPushButton *m_large = nullptr, *m_large_save = nullptr, *m_large_back = nullptr;
	class QLabel *m_large_name = nullptr;
	QSize large_room() const;
	void say_picture(class QListWidgetItem *item, const QString &words);
	QTimer *m_pictures_look = nullptr;
	void draw_pictures();
	void next_picture();
	void say_waits(quint64 bytes);
	void place_large();
	int save_step();
	void save_stopped();
	/* The open conversation's newest line, as last shown: its id and
	 * state, and for a group who read it. Empty until a refresh. */
	QByteArray m_newest_seen;
	/* Looks for each undrawn sticker's art, by sticker and words. */
	/* WHEN EACH STICKER'S ART WAS FIRST MISSED, monotonic ms: it is looked
	 * for a minute from then (sec 1534), counted in time rather than in
	 * looks, since every refresh looks and a busy conversation refreshes
	 * many times a second (sec 1563). */
	QHash<QByteArray, qint64> m_art_since;
	QElapsedTimer m_art_clock;
	int m_art_wait_ms = 60000;
	int m_touch_pin = -1;
	class fzn_several_bar *m_several = nullptr;
	QSet<QString> m_ticked;
	void show_ticks();
	/* LINES BEING SENT ON, sec 2291: each by what it is, and which has gone where. */
	class fzn_long_work *m_sending_on = nullptr;
	class fzn_send_on *m_send_on = nullptr;
	class fzn_space_view *m_space = nullptr;
	QStringList m_on_lines;
	QSet<QString> m_on_went;
	QVector<struct fzn_send_place> send_places();
	bool ask_send_on(const QStringList &lines);
	void send_on(const QVector<struct fzn_send_place> &to);
	void close_space();
	void ask_delete_several();
	class QGridLayout *m_write = nullptr;
	void lay_write(bool narrow);
	/* A PRESS HELD ON A LINE, sec 1541: its timer and where it began. */
	QTimer *m_hold = nullptr;
	QPoint m_hold_at;
	/* The line pressed, by its text: the press chooses it, the notice it
	 * offers shrinks the list, and the point no longer lies on it (sec
	 * 1543, fuzzypickles' 20261128T0031Z). */
	QString m_hold_line;
	/* A PRESS ON THE LINES UNDER WAY, and whether it has moved past the
	 * drag distance: a line is chosen by a press let go where it began, a
	 * drag of the finger being a scroll (sec 2015). */
	bool m_pressing = false, m_press_dragged = false;
	bool m_tapped_over = false; /* let go over a line's day, not on the line (sec 2154) */
	void press_ended(const QPoint &at);
	/* The sticker waiting for its words, empty pack for none. */
	QByteArray m_words_pack;
	quint64 m_words_id = 0;
	class QWidget *m_words_row = nullptr;
	QLabel *m_words_said = nullptr;
	void end_sticker_words();
	void apply_touch();
	QByteArray newest_now();
	QByteArray newest_line_now();
	QByteArray calls_now();
	/* Whose lines the list holds, so a newly opened one starts at its end. */
	QString m_place_for;
	/* FOLLOWING THE END until the reader scrolls away from it; the moves a
	 * refill makes itself are not the reader's. */
	bool m_follow = true, m_filling = false;
	/* LINES THAT CAME BELOW A READER SCROLLED UP, sec 1518: how many, said
	 * on m_below, and whether a read mark waits for the reader to get back
	 * to the end. */
	int m_unseen = 0;
	bool m_mark_owed = false;
	QPushButton *m_below = nullptr;
	void back_at_end();
	void end_in_sight();
	/* WHOM A GROUP'S LINES NAME, sec 2156: its people by this user's names,
	 * read as a line names somebody or an `@` is typed; the members offered for
	 * it; and THE LINES THAT NAME THIS USER not yet come to, oldest first, with
	 * the way to them. */
	QVector<struct fzn_rpc_person> m_people;
	QString m_people_for;
	QElapsedTimer m_people_read;
	class fzn_name_list *m_names;
	class fzn_line_people *m_line_people;
	bool show_people(int row, const QByteArray &id);
	class fzn_poll_votes *m_poll;
	class fzn_poll_ask *m_poll_ask;
	class fzn_meet_pick *m_meet_pick;
	class fzn_meet_ask *m_meet_ask;
	void close_pages();
	void read_poll(const struct about_lines &about);
	bool end_poll(const QByteArray &id);
	bool ask_poll(const QByteArray &text);
	QString meet(const QByteArray &line, const QByteArray &who, const QString &name, const QString &self);
	void look_checked();
	quint64 m_checked_s = 0;
	/* WHO WROTE A GROUP'S LINE, sec 2336, where the node does not say their key (sec 2411): found among the group's members as they are now, and else
	 * among the contacts: by the name or the digits `writer` its listing says. */
	struct written_by {
		QByteArray key, group; /* theirs, and the group's id; no key where nobody is found */
		bool contact = false;
	};
	bool find_writer(const QByteArray &writer, const QByteArray &known, written_by *out);
	bool ask_block(const QByteArray &writer, const QByteArray &key, const QString &said);
	bool block_writer(const QByteArray &key, const QString &said, bool on);
	bool open_member_ask(const QByteArray &writer, const QByteArray &key, const QString &said);
	bool m_can_block = false;
	QByteArray m_member_group; /* the one whose member is being asked */
	/* WHAT WHO IS INTRODUCED IS TO THIS USER: nobody, and may be asked; asked, and still to
	 * answer; or a contact. */
	enum met { MET_NOT, MET_ASKED, MET_CONTACT };
	met met_already(const QByteArray &who);
	bool may_meet(const class QListWidgetItem *item) const;
	QList<QByteArray> m_naming;
	QSet<QByteArray> m_lines_kept; /* those of its lines this user keeps, sec 2185 */
	bool m_can_keep = false; /* the node knows of keeping */
	void read_kept();
	/* WHEN WHAT IS SENT NEXT GOES, 0 for at once, and the waiting line it changes, by its id;
	 * when each file chosen goes, by its path, as it was as it was chosen (sec 2186). */
	class fzn_later_lines *m_later = nullptr;
	QScopedPointer<class fzn_blocked_people> m_blocked;
	bool show_blocked(const QByteArray &id);
	class fzn_later_when *m_later_when = nullptr;
	class QWidget *m_later_row = nullptr;
	QLabel *m_later_said = nullptr;
	class QPushButton *m_later_cancel = nullptr, *m_send_later = nullptr;
	class QTimer *m_send_hold = nullptr;
	bool m_send_held = false, m_can_later = false;
	QElapsedTimer m_send_held_at;
	qint64 m_later_at = 0;
	int m_later_looks = 0;
	QByteArray m_later_id, m_send_as;
	QHash<QString, qint64> m_due;
	void later_done();
	void later_let_go(bool words);
	void change_later(const struct fzn_later_row &row);
	void read_later();
	QSet<QByteArray> m_names_me; /* every line held that names them */
	QPushButton *m_named = nullptr;
	class fzn_pin_bar *m_pin = nullptr;
	class fzn_call_going *m_going = nullptr;
	void look_going();
	bool m_can_pin = true;
	void pin_now();
	void ask_unpin();
	const QVector<struct fzn_rpc_person> &people(bool fresh);
	QByteArray marked(const QByteArray &words, int room);
	void naming_ask();
	void naming_seen();
	bool fill_lines();
	QTimer *m_play = nullptr;
	QListWidgetItem *m_playing = nullptr;
	QByteArray m_playing_key;
	struct art;
	art *m_art; /* each sticker drawn, for the view's life */
	QString m_contact;
	uint32_t m_now;

	QLabel *m_title;
	QLabel *m_face = nullptr;
	class fzn_faces *m_faces;
	void draw_names();
	unsigned m_names_drawn = 0;
	std::function<void()> m_face_changed;
	void draw_face();
	/* "NAME is typing", under the lines (sec 1785). */
	QLabel *m_typing = nullptr;
	/* THIS USER'S TYPING TOLD TO the open contact: its key, read once a
	 * conversation; whether "typing" stands at the other end, and when it
	 * was last said, so it is said again only every FZN_RPC_TYPING_AGAIN_S. */
	QByteArray m_typing_key;
	QString m_typing_for;
	/* IN A GROUP, sec 1796: the key is the group's id, and its members'
	 * names are read with it, by their root keys. */
	bool m_typing_group = false;
	QHash<QByteArray, QString> m_typing_names;
	bool m_typing_on = false, m_typing_asked = false;
	QElapsedTimer m_typing_said;
	QByteArray typing_key();
	bool follow_name();
	QString draft_place(QString *before);
	QByteArray key_named(const QString &who);
	bool same_person();
	QByteArray open_who();
	QString changed_words() const;
	/* A LINE ALREADY WRITTEN IN THE BOX, to change it: what was being typed is put aside,
	 * and comes back at its end; or, with `keep`, before the words being changed to, both
	 * this person's still. */
	void begin_change(const QString &words, const QByteArray &file);
	void end_change(const QString &keep = QString());
	bool m_changing = false, m_later_went = false;
	/* THE LINE BEING CHANGED went, or was deleted, as `read_later` found. */
	void change_too_late();
	QByteArray conversation_key();
	class fzn_find_lines *m_find;
	class QPushButton *m_find_open;
	std::function<void(const QString &, const QString &)> m_renamed;
	void typing_edited();
	void typing_stop();
	QListWidget *m_lines;
	qtkit_line_box *m_text;
	QPushButton *m_send;
	QPushButton *m_older;
	QPushButton *m_send_file;
	QPushButton *m_react;
	/* THE LINES HELD, sec 2006: every page the node gave, newest first,
	 * and where the oldest ended -- so "Older lines" asks the next page
	 * alone and adds it alone, and a refresh asks the newest page and
	 * draws the rest from what is held, where each asked every line
	 * shown again and drew them all (fuzzypickles' year: 4.1 s at the
	 * 35th page). */
	struct held;
	held *m_held;
	bool ask_page(struct fzn_rpc_lines_place *place, QVector<struct fzn_rpc_group_line> *rows, int *more);
	class QListWidgetItem *line_item(const struct fzn_rpc_group_line &h, const struct about_lines &about,
	                                 uint32_t now) const;
	bool draw_held(bool mark, uint32_t now);
	void look_unread();
	void find_unread(bool marking);
	void go_without(const QVector<struct fzn_rpc_group_line> &before);
	class QTimer *m_older_again;     /* the older pages held, asked again one by one (sec 2158) */
	void older_later();
	void older_again();
	QByteArray m_people_of;          /* the line who has read is shown of */
	void say_days(uint32_t now, int rows);
	int unread_row() const;
	class fzn_notice_line *m_notice;
};

#endif /* FZN_GUI_CONVERSATION_VIEW_H */
