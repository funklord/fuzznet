/*
 * One group's members, as a widget: fuzznet sec 1143.
 *
 * The group half of fuzzypickles' conversation row menu (inbox 1553Z, item
 * 3): who is in the group and who of them is an admin, this user marked
 * "you"; for an admin, adding one of this user's contacts, removing a
 * member, and making a member an admin or no longer one -- a PROPOSAL until
 * a majority of the admins asks the same (secs 627, 1012), said with how
 * many have; whether a member added later gets the earlier lines (sec 625);
 * and leaving the group, which forgets it here.
 *
 * A member who is no contact of this user is named by what the roster can
 * say of it and cannot be acted on by name, since every verb names a
 * contact.
 *
 * A DEVICE ITS OWN PERSON TOOK OUT that the group still lists (sec 2052)
 * reads on until the group's log takes it out: said under the roster to an
 * admin, with the one act that takes it out, asked by pressing again.
 *
 * Through the typed client on the host's ask callback
 * (`rpc_ask.h`). NO Q_OBJECT AND THEREFORE NO moc.
 */
#ifndef FZN_GUI_GROUP_VIEW_H
#define FZN_GUI_GROUP_VIEW_H

#include "notebook_view.h"
#include "press_again.h"

#include <QByteArray>
#include <QString>
#include <QStringList>
#include <QWidget>

#include <functional>

class QCheckBox;
class QComboBox;
class QLabel;
class QLineEdit;
class QListWidget;
class QPushButton;
struct fzn_gui_rpc;

class fzn_group_view : public QWidget {
public:
	/* WHAT CHANGED, TOLD THE HOST (sec 1545): the changes start in this
	 * view now, so a host that lists the groups or names their members is
	 * told -- the group left, and its members added, removed or made or
	 * unmade admins. */
	void on_left(std::function<void(const QString &group)> left);
	/* A MEMBER'S BADGE FROM THE HOST, sec 1549: called with a member's
	 * contact name at each refresh; empty for none, `*stale` set to dim it. */
	void set_badge(std::function<QString(const QString &name, bool *stale)> badge);
	void on_members_changed(std::function<void(const QString &group)> changed);
	fzn_group_view(fzn_notebook_view_ask_t ask, void *ask_ctx, QWidget *parent = nullptr);
	~fzn_group_view() override;

	/* Which group, by its name; refresh() then shows it. */
	void set_group(const QString &name);

	/* Ask for its members, the contacts not in it, and its earlier-lines
	 * setting. Whether the node answered. */
	bool refresh();
	/* THE MEMBER AT `row`, who is no contact, blocked or no more, sec 2293: what they ask reaches
	 * this user no longer, and their lines are not shown. False where it is not begun. */
	bool block(int row, bool on);

	/* WHAT A PERSON DOES, public because a headless test cannot click.
	 * A row is a member, counted from 0 as shown. */
	bool add_member(const QString &contact);
	bool remove_member(int row);
	bool set_admin(int row, bool make);
	bool set_earlier(bool on);
	bool leave();
	/* THE GROUP GIVEN ANOTHER NAME, sec 2142, for every member: an admin's.
	 * `ask_name` shows the line to type it in, holding the name it has;
	 * `rename` gives it, refused in words where another group of this user's
	 * has it. */
	void ask_name();
	bool rename(const QString &name);
	/* THE NAME CHANGED, told the host once the node took it: from here, or
	 * seen by a refresh after another device or admin gave it. The host's own
	 * lists name the group by it, and its open conversation is `@to`. */
	void on_renamed(std::function<void(const QString &from, const QString &to)> renamed) { m_renamed = std::move(renamed); }
	QString group() const { return m_group; }
	/* THE GROUP'S PICTURE, sec 2265, for everyone in it: an admin's. Made small and
	 * plain from the file, off the window's thread, as a person's own is; false with the
	 * reason said where it was not begun. `picture_offered` is whether this user may
	 * choose one here, `picture` the bytes shown. */
	bool set_picture(const QString &path);
	bool clear_picture();
	bool picture_offered() const;
	QByteArray picture() const;
	/* A MEMBER WHO IS NO CONTACT ASKED TO BE ONE, sec 2266. `ask_contact` shows the two lines
	 * to type: what this user calls them, and the name this user gives, which is all that the
	 * one asked reads besides a key and the groups the two share. `send_contact_ask` asks the
	 * member shown in ROW, and says so; `contact_ask_offered` whether ROW is one to ask. */
	void ask_contact();
	bool contact_ask_offered(int row) const;
	bool send_contact_ask(int row, const QString &name, const QString &self);
	/* PEOPLE LET IN BY A CODE, sec 2270: the panel that makes one, shows it and takes it back,
	 * shown or put away; an admin's. */
	void show_code(bool on);
	bool code_offered() const;
	class fzn_group_code_view *code_panel() const { return m_code; }
	/* THE FIRST DEVICE ITS PERSON TOOK OUT, taken out of the group, sec 2052. */
	bool take_out_device();

	/* WHAT IS ON SCREEN: each member as said, the contacts offered to add,
	 * whether this user may change who is in it, and the status line. */
	QStringList members() const;
	QStringList addable() const;
	bool may_change() const;
	bool earlier() const;
	QString status() const;

	/* A PERSON'S PICTURE CHANGED: a host subscribed to fuzznetd's events calls this on
	 * `event picture WHOSE`; without it the view looks again as it refreshes, at most each
	 * half minute. The pictures are asked for in binary, which a test answers. */
	void picture_event(const QString &whose);
	void answer_binary(int (*answer)(void *ctx, const uint8_t *msg, size_t len, uint8_t *reply, size_t reply_cap,
	                                 size_t *reply_len),
	                   void *ctx);
	/* THE DEVICES TAKEN OUT BY THEIR PERSON AND LISTED STILL, as said: each its
	 * member and the first 16 digits of its key. */
	QStringList taken_out() const;

private:
	QString member_name(int row) const;
	QString member_said(int row) const;
	void enable();

	struct fzn_gui_rpc *m_rpc;
	class fzn_faces *m_faces;
	unsigned m_names_drawn = 0;
	class fzn_ask_aside *m_giving; /* a picture being given */
	void draw_faces();
	std::function<void(const QString &)> m_left, m_members_changed;
	std::function<QString(const QString &, bool *)> m_badge;
	std::function<void(const QString &, const QString &)> m_renamed;
	QString m_group;
	/* THE GROUP'S ID, from its last roster, by which it is found again under
	 * another name (sec 2142). */
	QByteArray m_id;
	bool follow_name();
	class fzn_group_code_view *m_code = nullptr;
	QPushButton *m_code_ask = nullptr;
	QWidget *m_contact_row = nullptr;
	QPushButton *m_contact_ask = nullptr;
	QPushButton *m_block = nullptr;
	class fzn_blocked_list *m_blocked = nullptr;
	void judge_block();
	void mark_blocked();
	QLineEdit *m_contact_name = nullptr, *m_contact_self = nullptr;
	void show_contact_ask(bool on);
	void judge_contact_ask();
	bool m_filling = false; /* the rows are being written anew */
	QByteArray m_contact_of; /* whom the lines are for */
	void show_naming(bool on);
	bool m_admin;
	/* Whether the earlier-lines setting was read (sec 1540). */
	bool m_earlier_known = false;

	QLabel *m_title;
	QListWidget *m_members;
	QComboBox *m_contacts;
	QPushButton *m_add;
	QPushButton *m_remove;
	QPushButton *m_make_admin;
	QPushButton *m_unmake_admin;
	QCheckBox *m_earlier;
	QPushButton *m_leave;
	QPushButton *m_name_ask;
	QLabel *m_picture;
	QPushButton *m_picture_choose, *m_picture_clear;
	QWidget *m_name_row;
	QLineEdit *m_name;
	/* SEC 2052: what is said of them, the act, and each one's key in hex and its member. */
	QLabel *m_taken_note;
	QPushButton *m_take_out;
	QStringList m_taken_keys, m_taken_said;
	/* THE DEVICES THAT CAN READ NOTHING, sec 2221, and what is said of them. */
	QStringList m_unsealable_said;
	QLabel *m_unsealable_note;
	fzn_press_again m_again; /* Leave, Remove and the admin acts asked again, secs 1515, 1720 */
	QLabel *m_status;
};

#endif /* FZN_GUI_GROUP_VIEW_H */
