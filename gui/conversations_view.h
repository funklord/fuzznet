/*
 * Every conversation, as a list, as a widget: fuzznet sec 1138.
 *
 * What a messenger opens on (fuzzypickles inbox 1553Z, item 3): contacts
 * and groups under two headings, newest first, each with its newest line
 * and when it came ("you: see you at 8", "a file: photo.jpg", "a sticker:
 * waving") and how many lines are unread. Two requests a refresh, whatever
 * the user holds: `list message newest` (sec 1136) and `list message unread`
 * (sec 1084), with the names from the contact and group listings.
 *
 * Choosing a conversation tells the host, which opens it -- a contact by
 * its name, a group as `@NAME`, as `conversation_view` takes them.
 *
 * Lines and names are other people's words, in caret form (sec 1126).
 *
 * EACH ROW'S MENU (sec 1144, fuzzypickles 1553Z item 3): a contact's
 * offers sending a file, a call, a video call, and sharing this user's
 * location with it or no longer; a group's offers sending a file, calling
 * everyone in it, and its members and admins. Sharing is done here; the
 * rest is the host's, told what and to whom -- a contact's name, `@NAME`
 * for a group, and for calling a group its members' names joined by
 * commas, as `fzn_call_view::call` takes them.
 * Through the typed client on the host's ask callback (`rpc_ask.h`).
 * NO Q_OBJECT AND THEREFORE NO moc.
 */
#ifndef FZN_GUI_CONVERSATIONS_VIEW_H
#define FZN_GUI_CONVERSATIONS_VIEW_H

#include "asked.h"
#include "hidden_file_words.h"
#include "notebook_view.h"
#include "press_again.h"

#include <QHash>
#include <QScopedPointer>
#include <QColor>
#include <QFontMetrics>
#include <QString>
#include <QSet>
#include <QStringList>
#include <QVector>
#include <QWidget>

#include <functional>
#include <stdint.h>

class QLabel;
class QLineEdit;
class QPushButton;
class QResizeEvent;
class QTimer;
class QTreeWidget;
class QTreeWidgetItem;
struct fzn_gui_rpc;

/* How long a deletion asked for once waits to be chosen again. */
#define FZN_CONVERSATIONS_CONFIRM_S 10

class fzn_conversations_view : public QWidget {
public:
	fzn_conversations_view(fzn_notebook_view_ask_t ask, void *ask_ctx, QWidget *parent = nullptr);
	~fzn_conversations_view() override;

	/* Ask for every conversation and show them. Whether the node answered. */
	bool refresh();
	/* A NEW GROUP named `name`, this user its only member until members are
	 * added from its menu (sec 1483): whether the node made it, said either
	 * way. The New group button asks the name and calls this. */
	bool create_group(const QString &name);
	/* THE NAME ASKED INLINE, sec 1496: New group shows a line under the
	 * list for the name, no dialog; `ask_group_name` is that button. */
	void ask_group_name();

	/* WHAT TO DO WHEN ONE IS CHOSEN: given the contact's name, or `@NAME`.
	 * One click or tap opens it (sec 1496), as a messenger's list does. */
	void on_open(std::function<void(const QString &)> open);
	/* THE OPEN ONE, sec 1496: on a desktop it stays chosen in the list,
	 * across refreshes, and the host may set it -- a contact by name, a
	 * group by its name with `is_group`. Whether it is listed. */
	bool select(const QString &name, bool is_group);
	QString chosen() const;
	/* TOLD WHEN THE CHOICE CHANGES: what is chosen now (empty for none),
	 * and whether a person chose it or a refresh lost it -- or found the
	 * chosen group under the name an admin gave it since (sec 2142): its new
	 * `@NAME`, and false. */
	void on_chosen(std::function<void(const QString &to, bool by_person)> told) { m_chosen_told = told; }
	/* THE CHOSEN ONE'S MENU, for a phone's More button: its actions, and
	 * the menu shown under `at` (global). Empty, and nothing shown, with
	 * none chosen. */
	QStringList chosen_actions();
	bool act_chosen(const QString &action);
	void show_chosen_menu(const QPoint &at);
	/* ONLY THOSE NAMED SO, sec 2145: rows whose contact or group has `words` in
	 * its name, whatever its case; empty for all. A person types it over the
	 * list, where a line for it is offered once there are LISTED_LONG of them. */
	void find_named(const QString &words);
	static constexpr int LISTED_LONG = 8;
	/* PUT AWAY, sec 2168, from a row's menu: out of the list with its lines
	 * kept, on every device of the user's, under one row at the list's end,
	 * "Put away (3)", which opens them; back by itself once somebody else says
	 * something in it, unless it is muted here. `open`, `actions` and `act`
	 * count them as a group of their own, 2. None of `unread_total`: each is
	 * silent already. Finding a name finds them, and `select` holds for one. */
	void show_away(bool shown);
	bool away_shown() const;
	/* COUNTS FOR A HOST'S STATUS STRIP AND TASKBAR, sec 1496: contacts and
	 * groups listed, and the unread lines across them all -- one more for each
	 * marked unread by hand (sec 2145); changed at once by `mark_read`, which a host calls as it marks one read. */
	int contacts_count() const;
	int groups_count() const;
	size_t unread_total() const;
	/* MUTED, sec 1766, from a row's menu, on every device of the user's or on this one
	 * alone, which the row then says (sec 2180): its lines are listed
	 * and counted on its row as ever, dimmed, and are none of `unread_total`,
	 * which is what asks for a person's attention. `muted` is for a host that
	 * notifies, to ask before it does: NAME or `@NAME`. MUTED FOR A TIME, sec
	 * 2153, it is muted no longer once that has passed, and the row says until
	 * when: an hour, eight, the morning, a week, or until unmuted. */
	bool muted(const QString &to) const;
	/* WHETHER A LINE UNREAD NAMES THIS USER in the group `@NAME` and is to be
	 * told though it is muted, sec 2156: a host that notifies does where a
	 * conversation is not `muted`, or is this. Such lines are of `unread_total`
	 * too. */
	bool named(const QString &to) const;
	void mark_read(const QString &to);
	/* THE HOST'S CONTROLS (sec 1496): the Refresh and New group buttons
	 * and the status line hidden where the host has its own; the layout
	 * pinned flat (1) or under headings (0), or by width (-1). */
	void set_controls_shown(bool shown);
	/* EVERY ACT'S RESULT OR REFUSAL, said on the status line and told here
	 * (sec 1508), for a host whose own controls hide that line. */
	void on_notice(std::function<void(const QString &line)> told) { m_notice_told = told; }
	/* A GROUP'S MEMBERS OR ADMINS CHANGED from its menu: the group named,
	 * so a roster the host shows follows at once (sec 1508). */
	void on_members_changed(std::function<void(const QString &group)> told) { m_members_told = told; }
	/* NEW GROUP HANDED TO THE HOST, which opens a `fzn_new_group_view`
	 * of its own -- several at once if it likes (sec 1508); unset, the
	 * name is asked on a line under the list. */
	void on_new_group(std::function<void()> told) { m_new_group_told = told; }
	/* LOCATION SHARED OR NO LONGER, from a contact's menu, once the node
	 * took it (sec 1513): the contact and which, so the host says what is
	 * true of this device -- location off here, a permission to ask. */
	void on_location_shared(std::function<void(const QString &contact, bool on)> told)
	{
		m_location_told = [told](const QString &contact, bool on, bool) { told(contact, on); };
	}
	/* AND WHETHER IT REACHED EVERY DEVICE of the user's, sec 2028: `everywhere`
	 * false where this device may not write the estate's settings and the share
	 * changed here alone, the others serving what they did. */
	void on_location_shared(std::function<void(const QString &contact, bool on, bool everywhere)> told)
	{
		m_location_told = told;
	}
	/* IS IT REALLY THEM (sec 1873), from a contact's menu: their key in 64 hex and the name
	 * they are known by, for the host to show `fzn_check_view` with where it has the room.
	 * Offered only where a host takes it. */
	void on_check(std::function<void(const QString &key, const QString &name)> told) { m_check_told = told; }
	void set_layout(int flat);
	/* THE QUIET ASKED OF AGAIN, as each minute: true where the list was read anew for it. */
	bool hours_turned();
	/* WHETHER THE OPEN ONE STAYS CHOSEN (sec 1512): 1 as on a desktop, 0 as
	 * on a phone, where opening leaves the list; -1, the default, by the
	 * flat layout -- a host whose phone keeps headings says 0. */
	void set_keep_chosen(int keep);

	/* WHAT A PERSON DOES, public because a headless test cannot click:
	 * choose the `row`th conversation under contacts (`group` 0), groups
	 * (1) or those put away (2), counted from 0 as shown. */
	bool open(int group, int row);

	/* WHAT TO DO WITH A ROW'S MENU CHOICE the host carries out: `what` is
	 * file, call, video or members, `to` as above. */
	void on_action(std::function<void(const QString &what, const QString &to)> act);

	/* A row's menu as offered, and choosing from it -- public because a
	 * headless test cannot open a menu. */
	QStringList actions(int group, int row);
	bool act(int group, int row, const QString &action);
	/* A CONVERSATION WRITTEN OUT AS TEXT, sec 1991 -- "Save the conversation
	 * as text..." in a row's menu: `conversation` NAME or @GROUP, to `path`,
	 * or where the person chooses when it is empty. Whether it was written. */
	/* A CONVERSATION CLEARED up to now, on every device of this user's (sec 2159), as "Clear
	 * chat" on its row does: asked once, it says what goes; asked again within some seconds
	 * it does it. `conversation` a contact's name or `@GROUP`. */
	bool clear_chat(const QByteArray &key, const QString &who, const QString &conversation);
	bool export_to(const QString &conversation, const QString &path);
	bool export_by(const QString &conversation, const QByteArray &who, const QString &path);

	/* The clock, seconds since 1970; 0 reads the system's. */
	void set_now(uint32_t utc_s);
	/* A CONTACT'S BADGE beside its name, sec 1232, from whatever the host
	 * keeps -- a location view's `badge_for`, say: the text for a name,
	 * empty for none, and `*stale` set where it should be dimmed. Read at
	 * each refresh. */
	void set_badge(std::function<QString(const QString &name, bool *stale)> badge);
	/* A FILE NOT TO BE HAD, sec 2089 -- one whose name holds a sign that
	 * hides (sec 2071): a row says "a file, not to be had: its name holds
	 * signs that do not show" unless the host gives its own words here,
	 * from the name with each such sign written as `<U+XXXX>` and the size
	 * claimed; empty words keep fuzznet's. One refused for anything else,
	 * its scheme and two key fields whole (sec 2094), says "a file, not to
	 * be had: what it says of the file cannot be read", the host told
	 * FZN_HIDDEN_FILE_UNREADABLE with no name or size. Read at each
	 * refresh. */
	void set_hidden_file_words(fzn_hidden_file_words_t words);
	/* WHY A ROW'S ACTION CANNOT BE TAKEN, where it is offered disabled --
	 * empty where it can. As `actions` last offered it. */
	QString refused(const QString &action) const;

	/* A PERSON'S PICTURE CHANGED, sec 2225: a host subscribed to fuzznetd's events calls this
	 * on `event picture WHOSE`; without it the view looks again as it refreshes, at most each
	 * half minute. The pictures are asked for in binary, which a test answers. */
	void picture_event(const QString &whose);
	void answer_binary(int (*answer)(void *ctx, const uint8_t *msg, size_t len, uint8_t *reply, size_t reply_cap,
	                                 size_t *reply_len),
	                   void *ctx);
	/* A CONTACT'S PICTURE WHERE THERE IS NONE, sec 1264, fuzzypickles' walk
	 * against LINE: the name's initial in a circle of a colour the name
	 * picks, the same everywhere for one name, dark enough that its white
	 * initial clears 4.5:1 (WCAG). The circle is the initial's own ground,
	 * so it needs nothing of the desktop's. Shown on a phone's flat list. */
	static QColor initial_colour(const QString &name);
	/* BY KEY, sec 1496: two contacts sharing a name look different. */
	static QColor key_colour(const QByteArray &key);
	/* WHAT A ROW SHOWS IN `width` px, sec 1517: the name whole, and only
	 * the rest after it cut -- the name itself cut only when it alone does
	 * not fit. */
	static QString row_shown(const QFontMetrics &fm, const QString &name, const QString &rest, int width);
	/* ONE LIST ON A PHONE, sec 1245: whether the rows are shown flat --
	 * contacts and groups together, newest first, a group marked -- not
	 * under two headings. `open` and `act` count a kind's rows either way. */
	bool flat() const;

	/* WHAT IS ON SCREEN: each heading, then each conversation beneath it
	 * indented, as shown; the status line. */
	QStringList shown() const;
	QString status() const;

protected:
	/* UNDER 400 PIXELS, one list; wider, two headings (sec 1245). */
	void resizeEvent(QResizeEvent *event) override;

public:
	/* WHAT WAITS TO BE SENT, in every conversation, and what was not sent (sec 2186): said
	 * under the list and opened in its place (`later_lines.h`). */
	class fzn_later_lines *later() const { return m_later; }
	/* DO NOT DISTURB, sec 2288 (`quiet_page.h`): whether everybody is kept quiet now, and the
	 * page where that is set, opened in the list's place -- for a host's own menu, where it has
	 * the controls hidden; false where the node cannot. `muted` says so of each who is. */
	bool quiet() const;
	bool open_quiet();
	class fzn_quiet_page *quiet_page() const { return m_quiet; }

private:
	class fzn_later_lines *m_later = nullptr;
	QScopedPointer<class fzn_blocked_people> m_blocked;
	class fzn_quiet_page *m_quiet = nullptr;
	QPushButton *m_quiet_button = nullptr;
	bool m_controls = true; /* as `set_controls_shown` has it */
	void lay_out();
	/* THE COLUMNS' WIDTHS BY WHAT MATTERS, sec 1517: the names first. */
	void fit_columns();
	bool eventFilter(QObject *watched, QEvent *event) override;
	void members_menu(const QString &group, QStringList *out);
	bool member_act(const QString &by, const QString &group, const QString &action);
	/* WHOM A MEMBER'S NAME STOOD FOR as the menu was drawn, by their keys: the
	 * menu's own loop runs while a name changes hands. */
	QHash<QString, QByteArray> m_members, m_members_drawn;
	QByteArray member_key(const QString &by, const QString &who, bool joins);
	/* A deletion asked for once, by group, and when: chosen again in time,
	 * it is done (sec 1246). */
	QString m_armed;
	qint64 m_armed_at = 0;
	/* A ROW AS READ, kept to lay out again at another width. */
	struct row {
		QString name, text, when, open;
		QByteArray key; /* the contact's key or the group's id, sec 1274 */
		size_t unread;
		uint64_t stime_ms; /* the newest line's, for the view's own order */
		QString standing; /* why a contact no longer active cannot be sent to, sec 1499 */
		QString waiting; /* how long its oldest line has waited undelivered, sec 1501 */
		int kind;
		int name_len = 0; /* how much of text is the name, sec 1517 */
		bool muted = false;
		/* ITS UNREAD LINES THAT NAME THIS USER, sec 2156, and how many of them
		 * are told though it is muted. */
		size_t named = 0, named_told = 0;
		bool hushed = false; /* not muted, and kept quiet now: sec 2288 */
		bool muted_here = false; /* on this device alone, sec 2180 */
		uint32_t muted_left = 0; /* what is left of it, in seconds; 0 for good (sec 2153) */
		bool pinned = false, marked = false; /* at the top; marked unread by hand (sec 2145) */
		bool away = false; /* put away, sec 2168 */
		bool draft = false; /* something typed there waits to be sent, sec 1766 */
	};
	/* READ MARKS FOR ONE CONVERSATION, sec 1274: "Read marks: ..." entries,
	 * the one standing marked; and choosing one. And "Typing: ...", whether
	 * they see this user typing (sec 1813). */
	void read_marks_menu(const QByteArray &key, QStringList *out);
	void fade_menu(const QByteArray &key, QStringList *out);
	bool fade_act(const QByteArray &key, const QString &conversation, const QString &action);
	bool read_marks_act(const QByteArray &key, const QString &name, const QString &action);
	/* THE ROWS' FLAG of FZN_RPC_MARK_*, set and said by a menu's act; and an
	 * unread mark let go, as its conversation is opened (sec 2145). */
	bool mark(const QByteArray &key, const QString &to, int what, bool on);
	bool put_away(const QByteArray &key, const QString &to, bool on);
	/* THE ROW OVER THOSE PUT AWAY, null for none; whether a person opened it;
	 * whether it is being laid out, when its folding is not theirs; and
	 * whether the node knows of putting away at all. */
	QTreeWidgetItem *away_head() const;
	bool m_away_open = false, m_laying = false, m_can_put_away = false;
	void unmark(const QString &to, const QByteArray &key = QByteArray());
	QVector<row> m_rows;
	/* How many conversations the last refresh had room for. */
	size_t m_room = 0;
	/* A GROUP MADE AND NOT ANSWERED, sec 2027: made again by the same
	 * name, the node answers the group it made then. */
	fzn_gui_asked m_unanswered;
	bool m_flat = false;
	QTreeWidgetItem *row_item(int group, int row) const;
	int sharing(const QString &contact, const QByteArray &key);
	/* A GROUP'S MEMBERS THIS USER CAN NAME, this user not among them; 0
	 * when the node could not say. */
	bool callable(const QString &group, QStringList *who);
	std::function<QString(const QString &, bool *)> m_badge;
	fzn_hidden_file_words_t m_hidden_file_words;
	/* Each action `actions` offered disabled, with why. */
	QHash<QString, QString> m_refused;

	struct fzn_gui_rpc *m_rpc;
	class fzn_faces *m_faces; /* their pictures */
	unsigned m_names_drawn = 0; /* as `m_faces` counts what people call themselves */
	int face_px() const;
	void draw_faces();
	std::function<void(const QString &)> m_open;
	std::function<void(const QString &, const QString &)> m_act;
	uint32_t m_now;

	QTreeWidget *m_tree;
	QLineEdit *m_named; /* part of a name, the rows shown by it (sec 2145) */
	QTimer *m_hours_turn; /* a chat's own quiet hours looked at each minute, sec 2297 */
	QSet<QByteArray> m_kept_quiet;
	QTimer *m_mute_ends; /* asked again as the first mute ends (sec 2153) */
	class qtkit_refill *m_refill = nullptr; /* a row pressed is not refilled under it */
	QPushButton *m_refresh;
	QPushButton *m_new_group;
	QLabel *m_status;
	QLineEdit *m_group_name;
	QPushButton *m_make_group;
	QWidget *m_group_row;
	QString m_chosen, m_last_open, m_restored;
	QByteArray m_chosen_key; /* the chosen one's, found again under another name (sec 2142) */
	qint64 m_last_open_at = 0;
	int m_layout_pin = -1, m_keep_chosen = -1;
	void let_go_unless_kept();
	void apply_touch();
	std::function<void(const QString &, bool)> m_chosen_told;
	fzn_press_again m_clear_again; /* Clear chat asked again, sec 2159 */
	std::function<void(const QString &)> m_notice_told, m_members_told;
	std::function<void()> m_new_group_told;
	std::function<void(const QString &, bool, bool)> m_location_told;
	std::function<void(const QString &, const QString &)> m_check_told;
	void say(const QString &line);
	void opened(const QString &to);
	QByteArray key_of(const QString &open) const;
	void show_menu(QTreeWidgetItem *item, const QPoint &at);
	QTreeWidgetItem *item_of(const QString &open, int kind, const QByteArray &key) const;
};

#endif /* FZN_GUI_CONVERSATIONS_VIEW_H */
