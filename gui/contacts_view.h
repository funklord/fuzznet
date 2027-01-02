/*
 * A user's contacts and the requests waiting to become contacts, as a widget
 * other software hosts, sec 1107 -- the register's "a contacts view" (sec
 * 1070), which every consumer showing who it talks to was writing alone.
 *
 * TWO LISTS: the contacts, each a name and the first bytes of its user's key;
 * and the pairing requests waiting here, each the name the requester PROPOSES
 * beside its host's key. A request is unauthenticated until it is approved,
 * so its proposed name is never shown without the key the decision rests on
 * (the client refuses a name carrying a control character, rpc_limits.h).
 *
 * WHAT A PERSON DOES: approve a request under a name of their own -- the
 * proposed one offered -- or reject it; rename a contact, which is how two
 * holding one name come apart (sec 893); remove one. A contact in a state
 * (sec 1118) is listed with it; one removed on another host, or held by none
 * whose record stands, may be added back -- the same `add contact NAME KEY`
 * a rename asks, so the button says which it does. One removed for good is
 * not renamed or added back here.
 *
 * Through the typed client on the host's ask callback (`rpc_ask.h`), as the
 * objects and settings views are; the node's refusals in its words, and a
 * node that does not answer said to be so. NO Q_OBJECT AND THEREFORE NO moc.
 */

#ifndef FZN_GUI_CONTACTS_VIEW_H
#define FZN_GUI_CONTACTS_VIEW_H

#include "notebook_view.h"
#include "press_again.h"

#include <QString>
#include <QStringList>
#include <QWidget>

#include <functional>

struct fzn_gui_rpc;
class QLabel;
class QLineEdit;
class QPushButton;
class QTableWidget;

class fzn_contacts_view : public QWidget {
public:
	/* EVERY ACT'S OUTCOME TOLD THE HOST'S LOG (sec 1553). */
	void on_log(std::function<void(const QString &line)> log);
	fzn_contacts_view(fzn_notebook_view_ask_t ask, void *ask_ctx, QWidget *parent = nullptr);
	~fzn_contacts_view() override;

	/* Ask for the contacts and the requests and show both. Whether the node
	 * answered. */
	bool refresh();

	/* WHAT A PERSON DOES, public because a headless test cannot click. The
	 * name is the line typed: a request's local name, a contact's new one. */
	void select_contact(int row);
	/* THE CONTACT WITH THIS KEY, 32 bytes, chosen and brought into view (sec
	 * 2162), whatever name it goes by. Whether there is one. */
	bool select_key(const QByteArray &key);
	void select_request(int row);
	void set_name(const QString &name);
	bool approve();
	bool reject();
	/* THE CHOSEN REQUEST'S PERSON, OR THE CHOSEN CONTACT, BLOCKED, sec 2293, on every device of
	 * this user's and told nothing. False where it is not begun; what came of it is said. */
	bool block_request();
	bool block_contact();
	/* THOSE WHO ARE, each let ask again there. */
	class fzn_blocked_list *blocked() const { return m_blocked; }
	bool rename();
	bool remove();
	/* WHOEVER WAS REMOVED HERE LAST, a contact again, sec 2337: they stand in no list any more. */
	bool put_back();
	/* THE CHOSEN CONTACT, who was asked and never answered, asked anew (sec 2337). */
	bool ask_again();
	/* WHAT THE CARD'S LINE HAS for whoever's card it is, and for this user to be read by. */
	void set_card_names(const QString &theirs, const QString &own);
	/* MAKING A CONTACT, sec 1484: this host's card as text -- `FZC1:...`,
	 * what the other side adds -- or empty where the node gave none; and
	 * the other side's card added, asking them to be a contact under
	 * `name` (the name their card offers where empty). The buttons copy the
	 * one and ask for the other. */
	/* A HOST'S OWN RULE FOR NAMES, sec 1550 -- fuzzypickles': no name is
	 * both a contact's and a group's. Asked before approving, renaming and
	 * adding; a non-empty answer is the refusal, said, and nothing is
	 * asked of the node. The node's own rule (sec 893) is not this. */
	void name_allowed(std::function<QString(const QString &name)> veto);
	QString my_card();
	/* WHERE THIS HOST IS REACHED, CHOSEN, sec 1539: a card is refused
	 * while this host has no address, and the addresses its peers report
	 * seeing it at are then offered on a row of their own. What is
	 * offered, and the one at `row` written as this host's address -- the
	 * card shown after. */
	QStringList card_addresses() const;
	/* WHAT A REQUEST'S CHOICE SAYS (sec 1546): how long ago it was asked,
	 * from where, and the requester's whole key in groups of four. */
	/* Whether my card is drawn as a code (sec 1555). */
	bool card_drawn() const;
	/* WHAT A CONTACT'S CHOICE SAYS (sec 1556): where it is reached, its
	 * whole key in groups, and whether and how exactly it sees this user's
	 * location. */
	QString contact_detail(int row) const;
	/* THE CHOSEN CONTACT SEES THIS USER'S LOCATION, or no longer does (sec
	 * 1557), from this page as from the location view: `precision` a
	 * fzn_rpc_location_precision_t. Whether the node took it. */
	bool share_location(int precision);
	bool stop_sharing();
	QString request_detail(int row) const;
	/* IS IT REALLY THEM (sec 1873): the chosen contact's number to compare, opened beneath
	 * and closed again. */
	class fzn_check_view *check() const { return m_check; }
	bool open_check(bool on);
	bool use_card_address(int row);
	/* AN ADDRESS TYPED for the card (sec 1561), `HOST:PORT`, written as a
	 * chosen one is. */
	bool use_typed_address(const QString &address);
	/* THE HOST'S BADGE on each contact's row (sec 1561), as the
	 * conversations list and the group roster take one (secs 1232, 1549):
	 * where the contact is, from the host's own source, dimmed when
	 * `*stale` is set. Read at each refresh; nullptr for none. */
	void set_badge(std::function<QString(const QString &name, bool *stale)> badge);
	bool add_contact(const QString &card, const QString &name);
	/* A CARD OFFERED BY ANOTHER PROGRAM -- shared to the app as words, or
	 * handed at launch: the card line shown filled in, whose it is said
	 * where the card names them, and Ask given the focus. Nothing is sent
	 * until the person presses Ask, as the words came from elsewhere
	 * (fuzzypickles' ask, 2026-12-23). `said` is a line of the caller's
	 * own shown first, as where it came from. Whether it reads as a card. */
	bool offer_card(const QString &card, const QString &said = {});
	/* SEVERAL CARDS AT ONCE (sec 1559): pasted together, each asked under
	 * the name it offers; one alone takes the name box as add_contact
	 * does. How many were asked. */
	int add_cards(const QString &text);
	/* A CARD READ FROM A PICTURE (sec 1559) -- a camera's frame -- and
	 * asked as though pasted; the same card seen again is passed over.
	 * Whether one was asked. */
	bool scan_frame(const QImage &frame);
	/* AFTER ONE READ OFF A SCREEN, sec 2410: that it was their own, held out by them, which
	 * marks them checked. Whether that is offered, and said. */
	bool met_offered() const;
	bool say_met();
	/* A FRAME AS THE CAMERA HANDS IT: shown, so the person sees what they
	 * aim at, then scanned. A card read stops the camera, as the page or
	 * the card line put away does (fuzzypickles' Android walk, items 1
	 * and 2). Whether a picture is shown. */
	void camera_frame(const QImage &frame);
	bool viewfinder_shown() const;
	/* WHETHER THE HOST'S WAY TO ALLOW THE CAMERA is offered, where the
	 * platform refused it (allow_way.h). */
	bool allow_camera_offered() const;
	bool camera_running() const;

	/* THIS USER'S PICTURE, sec 2225: whether one can be chosen, which a node of before it does
	 * not say; the one there is, empty for none; one chosen from a file, made small and plain
	 * off the window's thread and given to the node; and taken away. False where it is not begun:
	 * what came of it is said on the status line. */
	bool picture_offered() const;
	QByteArray my_picture() const;
	bool set_picture(const QString &path);
	bool clear_picture();
	/* What this user calls themselves for those who know them from a group alone, empty for
	 * nothing, sec 2267; and what the node has. */
	bool set_my_name(const QString &name);
	QString my_name() const;
	/* A GROUP'S CODE IN THE CARD'S LINE, or before the camera, is looked at in a panel of its own
	 * (sec 2270); `on_group_joined` tells a host that lists the groups. */
	class fzn_group_join_view *join_panel() const { return m_join; }
	void on_group_joined(std::function<void(const QString &group)> joined) { m_group_joined = std::move(joined); }
	/* A PERSON'S PICTURE CHANGED: a host subscribed to fuzznetd's events calls this on
	 * `event picture WHOSE`; without it the view looks again as it refreshes, at most each
	 * half minute. The pictures are asked for in binary, which a test answers. */
	void picture_event(const QString &whose);
	void answer_binary(int (*answer)(void *ctx, const uint8_t *msg, size_t len, uint8_t *reply, size_t reply_cap,
	                                 size_t *reply_len),
	                   void *ctx);

	/* WHAT IS ON SCREEN: each contact as NAME KEY16, each request as
	 * PROPOSED KEY16, the name line, and the status line. */
	QStringList contacts() const;
	QStringList requests() const;
	QString name() const;
	QString status() const;
	/* WHAT THE CHOSEN CONTACT MAY FETCH from this host, sec 1504: its
	 * files by name, read as it is chosen (`get file shared NAME`). */
	QString shared() const;
	/* THAT LINE IS READ OFF THE WINDOW'S THREAD, sec 2202: whether it is being
	 * read. A program's own ask is called on the window's thread unless it
	 * says that it may be called on others (gui/ask_aside.h). */
	bool reading_shared() const;
	void ask_from_threads(bool safe);

private:
	void resizeEvent(class QResizeEvent *event) override;
	void hideEvent(class QHideEvent *event) override;
	class QLabel *m_viewfinder = nullptr;
	QPushButton *m_allow_camera = nullptr;
	void camera_trouble();
	QWidget *m_answer_row = nullptr;
	struct fzn_gui_rpc *m_rpc;
	class fzn_ask_aside *m_aside;
	/* The pictures, and this user's own being given or taken away. */
	class fzn_faces *m_faces;
	class fzn_ask_aside *m_giving;
	QWidget *m_picture_box = nullptr;
	QLabel *m_picture = nullptr, *m_picture_said = nullptr;
	QPushButton *m_picture_choose = nullptr, *m_picture_clear = nullptr;
	/* A group's code pasted or scanned, sec 2270. */
	bool look_at_group(const QString &code);
	class fzn_group_join_view *m_join = nullptr;
	std::function<void(const QString &)> m_group_joined;
	/* What this user calls themselves, sec 2267. */
	QWidget *m_called_row = nullptr;
	QLineEdit *m_called = nullptr;
	QPushButton *m_called_save = nullptr;
	QString m_called_was;
	void draw_faces();
	/* THE GROUPS EACH ASKER IS IN WITH THIS USER, sec 2266, asked aside. */
	class fzn_ask_aside *m_with;
	void read_groups_with();
	QString asker(int row) const;
	struct keys;
	keys *m_keys; /* each row's full key, contacts' and requests' */

	QTableWidget *m_contacts;
	/* A refresh waits while a finger is down on the contacts (sec 1989). */
	class qtkit_refill *m_refill = nullptr;
	QTableWidget *m_requests;
	QLineEdit *m_name;
	QPushButton *m_approve;
	/* WHY APPROVE WAITS, beside it (sec 2016): greyed, it said nothing. */
	class QLabel *m_approve_why = nullptr;
	/* Approve on, or off with its reason beside it and as its tooltip. */
	void approve_state();
	QPushButton *m_reject;
	QPushButton *m_block_request = nullptr, *m_block_contact = nullptr;
	class fzn_blocked_list *m_blocked = nullptr;
	QPushButton *m_rename;
	QPushButton *m_remove;
	QPushButton *m_refresh;
	QPushButton *m_my_card;
	QPushButton *m_add;
	QWidget *m_card_row;
	std::function<QString(const QString &name, bool *stale)> m_badge;
	class fzn_camera_feed *m_camera = nullptr;
	class fzn_qr_frame_reader *m_reader = nullptr;
	QPushButton *m_scan_card = nullptr;
	QByteArray m_scanned;
	void stop_camera();
	void close_card();
	class QComboBox *m_precision = nullptr;
	class QLabel *m_share_whom = nullptr;
	class QWidget *m_requests_box = nullptr;
	QPushButton *m_share = nullptr, *m_unshare = nullptr;
	bool set_share(bool on, int precision);
	class fzn_qr_view *m_card_qr = nullptr;
	std::function<QString(const QString &)> m_veto;
	bool vetoed(const QString &name);
	class fzn_own_address_row *m_address_row = nullptr;
	/* The refusal and its offer, when this device has no address, and what
	 * was asked for, done once one is written (sec 2208): the card where empty. */
	bool offer_addresses(const QString &refused, const QString &lead, std::function<bool()> then);
	std::function<bool()> m_address_then;
	bool show_card(const QString &said);
	QString m_name_for; /* the row the name box was filled for */
	QLineEdit *m_card_name, *m_card_self; /* what the card's person is called, and this user to them */
	QPushButton *m_ask_again, *m_put_back;
	QByteArray m_removed; /* whoever was last removed or blocked here, and what they were called */
	QString m_removed_name;
	void show_put_back();
	fzn_press_again m_again; /* Reject and Remove asked again, sec 1515 */
	QLineEdit *m_card;
	QPushButton *m_ask_card;
	QLabel *m_status;
	std::function<void(const QString &)> m_log;
	void say(const QString &line);
	class fzn_check_view *m_check = nullptr;
	QPushButton *m_check_open = nullptr, *m_met_button = nullptr;
	QByteArray m_added, m_met; /* whose card was last asked with, and whose was read off a screen */
	QString m_added_name, m_met_name;
	void offer_met();
	QLabel *m_shared;
	QString m_shared_name;
	QByteArray m_shared_who; /* whom it is asked of; empty for nobody */
	void read_shared(const QString &name, const QByteArray &key);
	void ask_shared();
};

#endif /* FZN_GUI_CONTACTS_VIEW_H */
