/*
 * The estate's machines and their peers, as one tree every fuzznet program
 * shows alike: fuzznet sec 1820, raidcfgd's design (sec 1816) built here.
 *
 * WORDS: a MACHINE is the computer -- what `host/machine` groups, what a wake
 * reaches and what is switched off; a PEER is one host key, one member. The
 * widget's text never says "host", which has meant both.
 *
 * TWO WAYS, one model: MACHINES, each with its peers under it, and PEERS, a
 * flat list. A machine says whether it is heard in three words (heard,
 * silent, never heard), what holds it up and until when, "waking" when it is
 * held and silent, and "may switch itself off" when its idle time is set
 * (sec 1815); and how many alarms stand on it (sec 1817).
 *
 * FED OR FETCHED: `set_rows` takes plain rows a program filled itself -- a
 * tray that is not the node's user learns the estate from its daemon's file
 * -- and `refresh` fills them through the node's ask callback
 * (`fzn_estate_rows`).
 *
 * A PROGRAM'S OWN: columns it adds and fills (`add_column`, `set_cell`, a
 * severity said in a word as well as by colour), a filter to its own peers
 * (`show_program`, the others greyed under their machines), an "All machines"
 * row where the choice is a filter (`set_allow_all`), the chosen machine and
 * peer told (`on_chosen`), and actions in the context menu (`add_action`).
 * Built in, the two a person needs of any machine: keep it up for an hour,
 * and let it go (sec 1815) -- where the tree has an ask; a tree fed rows with
 * none (a NULL ask) leaves them out. And what a person does when one is gone:
 * mark it lost or stolen, on this device, and take that back (sec 1831). NO Q_OBJECT AND THEREFORE NO moc.
 *
 * NEVER ON THE WINDOW'S THREAD, sec 2030 (netcfgd, 20261225T0100Z: a remote node that answered
 * late stalled every tab): each built-in that asks the node -- hold, let go, the switch, lost and
 * found, taken out, put in charge, a machine's settings read and set, and each step of joining --
 * asks on a thread of its own with a client of its own on the tree's ask, and its answer is posted
 * to the window. The row asked of says "asking..." until it lands there by its key, though the
 * rows were made anew meanwhile; the menu offers to stop waiting; one is asked of a row at a time.
 * THE ASK ITSELF is called where it is safe to: on the node's socket (fzn_notebook_view_socket_ask)
 * a job's client asks the socket itself; a program's own ask is called on the window's thread,
 * each line handed there and waited for, unless the program says with `ask_from_threads` that it
 * may be called from those threads, more than one at once -- then nothing of the window waits on
 * it. Either way its context outlives the tree's threads. Only `refresh` asks on the window's
 * thread all through, for a program that wants the rows read then; `reload` reads them off it.
 */
#ifndef FZN_GUI_ESTATE_TREE_H
#define FZN_GUI_ESTATE_TREE_H

#include "notebook_view.h"
#include "../local/estate.h" /* the rows in C, for a program with no Qt Widgets */

#include <QHash>
#include <QLineEdit>
#include <QList>
#include <QSet>
#include <QString>
#include <QStringList>
#include <QWidget>

#include <atomic>
#include <functional>
#include <memory>

struct fzn_gui_rpc;
class QLabel;
class QPushButton;
class QTreeWidget;
class QTreeWidgetItem;
class QTimer;

/* PAST SO MANY MACHINES the list has a line to find one by and a choice of which are shown
 * (sec 2355); a house with fewer sees them all at once, and no more on the screen for it. */
#define FZN_ESTATE_FIND_PAST 8

/* A PRESS HELD this long opens the machine menu, as a phone's long press. */
#define FZN_ESTATE_HOLD_MS 600

/* ONE PEER, plain data a daemon can write down and a tray read back. */
struct fzn_estate_row {
	QString machine;  /* host/machine's 16 hex digits; empty for a peer naming none */
	QString peer;     /* the peer's key, 64 hex digits */
	QString name;     /* its host/name; empty for none */
	QString program;  /* its host/program; empty for none */
	QString address;  /* where it is reached, as listed */
	qint64 heard_s;   /* seconds since its machine was heard; -1 never */
	bool self;        /* this peer */
	bool unlinked;
	int holds;        /* holds standing on it now */
	qint64 held_until; /* seconds since 1970; 0 none */
	qint64 idle_off_s; /* its host/idle-off; 0 never switched off */
	bool wakeable;     /* its host/wake is set */
	int alarms;        /* alarms standing on it */
	QString worst;     /* the worst one's level word; empty for none */
	bool lost = false; /* marked lost or stolen on this device (sec 1831) */
	bool out = false; /* no machine of theirs any more: taken out, or lost here (sec 2198) */
	bool beside = false; /* another here is on its machine by the word of both (sec 2194), and not by its own alone */
	int keeps_place = -1; /* whether it keeps its position (sec 2190): 1, 0, or -1 where it says nothing */
	int ring_refused = 0; /* it makes this device ring no more (sec 2194): FZN_RPC_RING_REFUSED or _BARRED */
	qint64 placed_s = 0;  /* its newest position held here, seconds since 1970; 0 for none */
	qint32 lat_e7 = 0, lon_e7 = 0;
	QStringList groups = QStringList(); /* the named groups it is in (group/member, sec 868) */
	QString version = QString();        /* the fuzznet it runs, as 0.60; empty from one that does not say (sec 2355) */
	QString acts_as = QString();        /* the key it is in charge as (sec 1949); empty for its own */
};

/* THE ROWS, through the node: this peer and each sibling. Empty, and *answered
 * 0, for a node that did not answer. fzn_rpc_estate_rows (local/estate.h) is
 * the same in C, with a line form for a tray; `_of` turns one into a row. */
QList<fzn_estate_row> fzn_estate_rows(fzn_rpc_t *c, bool *answered);
fzn_estate_row fzn_estate_row_of(const fzn_rpc_estate_row_t &row);

/* A SETTING OF A MACHINE, sec 1946: a host setting of each of its peers, which the machine acts
 * on as one (sec 1943 -- the shortest idle time, any peer's wake). Built in: how long nothing
 * holding it switches it off, and how it is woken. A program adds its own with `add_setting`. */
struct fzn_estate_setting {
	QString key;        /* the host setting, as `host/idle-off` */
	QString label;      /* what a person reads, a sentence's start */
	QStringList values; /* what may be set; empty for words the person types */
	QStringList words;  /* what each value says, beside `values`; the empty value is "not set" */
	/* WHAT MAY BE TYPED where there are no values, in words, and what is sent for what was: itself
	 * where this is not given. */
	QString hint = QString();
	std::function<QString(const QString &typed)> sent = nullptr;
};

/* A MACHINE'S STATE IN A PROGRAM'S EYES, sec 1992 (diskcfgd, 20261223T1345Z): a cell the tree
 * draws in a word and a colour, and sorts by, worst first. UNKNOWN is its own: a machine not
 * heard from is neither fine nor failing. */
enum fzn_estate_state { FZN_ESTATE_OK = 0, FZN_ESTATE_UNKNOWN = 1, FZN_ESTATE_WARNING = 2, FZN_ESTATE_CRITICAL = 3 };

/* A PROGRAM'S OWN CHOICE OF A MACHINE, per person, sec 1992: three ways, as a choice is kept
 * (fuzznet's working practice, a config file records choices): following the default, which is
 * DERIVED for each machine and said beside it -- diskcfgd's "may be off" from its idle time --
 * or yes, or no, pinned. The program keeps it, where it keeps the person's own: `read` answers
 * "", "yes" or "no" for a machine (16 hex digits), and `write` keeps one, "" for following,
 * saying why where it would not. All three are called on the window's thread. */
struct fzn_estate_choice {
	QString key;   /* the program's name for it, as `watched` */
	QString label; /* what a person reads, as "Watched" */
	std::function<bool(const QString &machine, const QList<fzn_estate_row> &peers, QString *why)> derived;
	std::function<QString(const QString &machine)> read;
	std::function<bool(const QString &machine, const QString &value, QString *why)> write;
};

/* WHAT A PROGRAM'S ACTION ANSWERED, sec 1992: done, or refused with why, in its words. */
struct fzn_estate_answer {
	bool done = false;
	QString words;
};
/* AN ACTION ASKED OFF THE WINDOW'S THREAD: run on a thread of its own, which touches no widget,
 * and answered in the tree. `stop` is set when the person stops waiting, for a program that can
 * stop early; its answer is then not shown. */
typedef std::function<fzn_estate_answer(const QString &machine, const QString &peer, const std::atomic<bool> &stop)>
        fzn_estate_ask_fn;

class fzn_estate_tree : public QWidget {
public:
	fzn_estate_tree(fzn_notebook_view_ask_t ask, void *ask_ctx, QWidget *parent = nullptr);
	~fzn_estate_tree() override;

	/* Fetch the rows through the node and show them, ON THE WINDOW'S THREAD: whether it answered.
	 * And the same off it (sec 2030), the rows shown as they land: whether it was asked. */
	bool refresh();
	bool reload();
	/* WHETHER ANYTHING IS BEING ASKED off the window's thread, of any row or none. */
	bool busy() const;
	/* THE PROGRAM'S ASK SAFE TO CALL FROM THE TREE'S THREADS, more than one at once (sec 2030):
	 * without it, a program's own ask is called on the window's thread. */
	void ask_from_threads(bool safe);
	/* Or show rows the program filled itself. */
	void set_rows(const QList<fzn_estate_row> &rows);

	void show_peers(bool peers); /* the flat peers view, or machines */
	void show_program(const QString &program); /* empty for every peer */
	void set_allow_all(bool allow);
	/* MACHINES AND NOTHING ELSE, for a program that only chooses one: no peers
	 * under them, and no switch to a view of peers. */
	void show_machines_only(bool only);

	/* A COLUMN OF THE PROGRAM'S, its index; and a cell of it for a machine
	 * (16 hex digits) or a peer (64): severity 0 fine, 1 note, 2 warning,
	 * 3 error, said in a word before the text. */
	int add_column(const QString &title);
	void set_cell(const QString &machine_or_peer, int column, const QString &text, int severity);

	/* THE CHOSEN, told: a machine and the peer chosen in it (empty when a
	 * machine row itself), both empty for "All machines". */
	void on_chosen(std::function<void(const QString &machine, const QString &peer)> chosen);
	void add_action(const QString &text, std::function<void(const QString &machine, const QString &peer)> act);
	/* AN ACTION ONLY WHERE `program` RUNS on the machine chosen (diskcfgd, 20261223T1345Z): offered
	 * greyed on another, as "Read its disks now" is nothing on a machine without diskcfgd. And
	 * whether one of the menu's actions, by its words, is offered for the machine chosen. */
	void add_action_where(const QString &program, const QString &text,
	                      std::function<void(const QString &machine, const QString &peer)> act);
	bool action_enabled(const QString &text) const;
	/* AND SETTINGS of its own beside the built-in ones, sec 1946, under the menu's Settings. */
	void add_setting(const fzn_estate_setting &setting);
	/* A STATE CELL of a program's column (sec 1992), drawn as its word and colour before `text`
	 * and sorted by its rank; a machine with none of its own shows its worst peer's. */
	void set_state(const QString &machine_or_peer, int column, fzn_estate_state state, const QString &text = QString());
	/* ROWS SORTED by a program's column, worst state first or the words in order; -1 for the
	 * node's order. A person sorts by pressing a column's title, again for the other way. */
	void sort_by(int column, bool worst_first = true);
	/* A PROGRAM'S CHOICES, under Settings beside its settings (sec 1992); and on the chosen
	 * machine what one stands at ("", "yes", "no"), the three ways offered in words, and one
	 * kept. */
	void add_choice(const fzn_estate_choice &choice);
	QString choice(const QString &key) const;
	QStringList choice_words(const QString &key) const;
	bool set_choice(const QString &key, const QString &value);
	/* AN ACTION ASKED OFF THE WINDOW'S THREAD, offered where `program` runs (empty for any),
	 * sec 1992: while it is asked the row says "asking...", then done or refused with why; the
	 * menu offers to stop waiting. `ask_action` asks it of the chosen, as the menu does; what
	 * the row says of it, by the machine's or the peer's key; and whether one is being asked. */
	void add_asked_action(const QString &program, const QString &text, fzn_estate_ask_fn ask);
	bool ask_action(const QString &text);
	QString asked(const QString &machine_or_peer) const;
	bool asking() const;
	void stop_asking();
	/* THE ANSWER LANDED, told (sec 2057, netcfgd 20261225T1017Z: it polled asking() so that its
	 * next action was not refused as one still waiting): run on the window's thread once for each
	 * answer of an asked action or a built-in of a row -- a hold, let go, the switch, lost and
	 * found, taken out, put in charge, a setting set -- after the row and the rows read with it are
	 * shown and the row is no longer asked of, so that the next may be asked from it. `key` is the
	 * row's (machine's 16 hex digits or peer's 64, lower case), `text` the action's words. Not
	 * for one stopped, nor for reading the settings, the rows or joining. */
	void on_answered(std::function<void(const QString &key, const QString &text, const fzn_estate_answer &answer)> answered);
	/* WHO MAY NOT TURN A MACHINE OFF (sec 1992, diskcfgd: a person who is not root, on a
	 * machine whose program is root's): the words why for a machine, empty where they may.
	 * Turn off is then shown greyed, the why read as it is pointed at, and refused unasked. */
	void set_turn_off_why_not(std::function<QString(const QString &machine)> why_not);
	/* WHY AN ACTION OF THE MENU IS GREYED on the chosen machine, by its words; empty for none. */
	QString why_not(const QString &text) const;

	/* JOINING, in the list (sec 1992): "Add a machine..." opens it under the list. On the new
	 * machine, its key to give (`join_key`, read as it opens); on one the others know, that key
	 * let in (`admit`, "KEY [HOST:PORT]"), answered with the line to give back, shown under it;
	 * on the new one again, that line joined (`join`, "CARD [HOST PORT]"). Each is asked off the
	 * window's thread (sec 2030): `joining` while one is, and `stop_joining` stops waiting. */
	void show_join(bool shown);
	QString join_key() const;
	bool admit(const QString &key);
	bool join(const QString &line);
	bool joining() const;
	void stop_joining();

	/* EACH SETTING'S LABEL, built in and the program's, in order. */
	QStringList settings() const;
	/* ON THE CHOSEN MACHINE: what `key` is, as read from its peers (the first that sets it) off
	 * the window's thread as it was chosen (sec 2030), empty for none or not read yet; whether
	 * they are read; and set on every peer of it, the empty value taking it away, asked off the
	 * window's thread: whether it was asked. */
	QString setting(const QString &key) const;
	bool settings_read() const;
	bool set_setting(const QString &key, const QString &value);

	/* WHAT A PERSON DOES, public because a headless test cannot click. Each that asks the node
	 * asks it off the window's thread (sec 2030), and says whether it was asked: what came of
	 * it lands on the row, and in the status line. */
	void choose(const QString &machine_or_peer); /* empty for "All machines", where that row is shown */
	bool keep_up(qint64 seconds); /* hold the chosen machine */
	bool let_go();                /* let go this peer's hold on it */
	bool turn(bool on);           /* the plain switch, sec 1827 */
	/* THE CHOSEN MACHINE LOST OR STOLEN, on this device (sec 1831): since
	 * `ago_s` seconds ago, 0 for keeping all it did but what removed this
	 * device, or with none of it kept. And found again. */
	bool mark_lost(qint64 ago_s, bool keep_nothing = false);
	/* What a device alone has, answered by a test: asked in binary alone. */
	void answer_binary(int (*answer)(void *ctx, const uint8_t *msg, size_t len, uint8_t *reply, size_t reply_cap,
	                                 size_t *reply_len),
	                   void *ctx)
	{
		m_binary = answer;
		m_binary_ctx = ctx;
	}
	bool mark_found();
	/* THE CHOSEN MACHINE MADE TO RING so that it is found, or no more (sec 2183): any but this
	 * one, and one marked lost too. What comes of it stands on its row, read again by the tree
	 * itself until it has ended; `read_rings` is that reading, public for a test. */
	bool ring(bool on);
	/* AND ONE THAT REFUSED THIS ONE, as whoever holds it said there, told to let it: heeded where this
	 * device is in charge of the estate (sec 2194). Offered while the last answer is a refusal. */
	bool ring_all_the_same();
	bool ring_refused_there() const;
	/* AND THE CHOSEN MACHINE LET MAKE THIS ONE RING AGAIN, refused by hand here (sec 2194). */
	bool let_ring();
	bool read_rings();
	/* Whether the chosen machine was asked from here and has not ended. */
	bool rings() const;
	/* How this one refuses the chosen machine: FZN_RPC_RING_BARRED, _REFUSED for a while, or 0. */
	int refuses_ring(QString *key = nullptr) const;
	/* WHERE IT IS, sec 2190: offered on a machine whose position is held here. `on_map` is told
	 * the machine and the peer whose position it is, for a program that shows its own map
	 * (fzn_location_view::show_device); with none, what opens a map on this device does. */
	void on_map(std::function<void(const QString &machine, const QString &peer)> open);
	bool show_on_map();
	/* *Lost or stolen...* asked from another view, at `at` on the screen over `over`: the menu of
	 * since when, and what it does (sec 1831). */
	void ask_lost_at(QWidget *over, const QPoint &at);
	/* TOLD EACH TIME WHAT THE TREE SAYS HAS CHANGED, its rows, an answer or the line under it: for
	 * a view that shows the same devices its own way. */
	void on_shown(std::function<void()> shown);
	/* AND ONE THAT WILL NOT TURN UP, marked already: taken out for every device of this
	 * user's, its standing with it, at the line it was marked at (sec 1869). For good.
	 * `lower_to`, where not 0, asked beside it as how many of those in charge a change takes
	 * from then on (sec 1937's offer). */
	/* One marked lost; or with `in_use`, one its person has no more use for (sec 2198). */
	bool take_out(unsigned lower_to = 0, bool in_use = false);
	/* THE LOWER k TO OFFER beside taking the chosen out, where it is in charge and losing one
	 * more after it would leave nobody able to change who is: 0 for none. */
	unsigned lower_offered() const;
	/* WHETHER `row`'s DEVICE IS IN CHARGE, by the key it acts as (sec 1949) among the roots. */
	bool in_charge(const fzn_estate_row *row) const;
	/* THE NAMES OF THE OTHER DEVICES IN CHARGE than this one and `out`, none marked lost: whom a
	 * taking out that waits for more of them names (sec 2026). */
	QStringList others_in_charge(const fzn_estate_row *out) const;

	/* THE ONLY DEVICE IN CHARGE, said under the list while another could still be put in
	 * charge (fuzzypickles' walk of the day something goes wrong, item 4): its words, empty
	 * when nothing is said; whom the button beside them would put in charge, empty for none
	 * (where this device is not the one in charge, it is done there); and that done. */
	QString alone_said() const;
	QString alone_offered() const;
	bool put_in_charge();

	/* THE ROWS THE TREE HOLDS (sec 2057): as last fed or read -- a built-in reads them again
	 * itself as it lands, so a program's own copy may be older -- with the name last seen kept for
	 * one marked lost. And the peers of a machine (16 hex digits) among them, in their order. */
	QList<fzn_estate_row> rows() const;
	QList<fzn_estate_row> peers_of(const QString &machine) const;

	/* WHAT IS ON SCREEN: each top row, and its children indented by two
	 * spaces, as "NAME | STATE | ALARMS"; and the status line. */
	QStringList lines() const;
	QString status() const;

	/*
	 * ONE AMONG HUNDREDS, sec 2355. `find` leaves the machines with every one of the words in a
	 * name, a program, an address, a group, the fuzznet it runs or the start of a key. `show_only` leaves one sort:
	 * "silent" those that do not answer, "alarms" those with one, "older" those on an older
	 * fuzznet than the newest here, "undone" those a change of many did not reach, "group:NAME"
	 * those of a named group (sec 868), "" every one. `sorts` is each offered with how many, in
	 * words.
	 */
	void find(const QString &words);
	void show_only(const QString &sort);
	QStringList sorts() const;
	/* THE NEWEST FUZZNET any of them runs, as 0.60; empty where none says. */
	QString newest() const { return m_newest; }

	/*
	 * MANY AT ONCE, sec 2355: with `choose_several` each machine has a box to tick, and what is
	 * asked is asked of every one ticked, a machine at a time and off the window's thread. Each
	 * row says what came of it as it does, the line under the list how far it has come, and
	 * `stop_many` ends it after the one being asked. Where some were refused or not come to,
	 * those alone stay ticked, to be asked again. `tick_shown` ticks every one shown but this
	 * machine and those marked lost, which a person ticks by hand, or takes every tick away.
	 */
	void choose_several(bool on);
	bool several() const { return m_several; }
	void tick(const QString &machine, bool on);
	void tick_shown(bool on);
	QStringList ticked() const;
	bool turn_many(bool on);
	bool keep_up_many(qint64 seconds);
	bool let_go_many();
	/* `key` set on every peer of each, the empty value taking it away; and each put in the group
	 * `name` or taken out of it, in its own group/member. */
	bool set_many(const QString &key, const QString &value);
	bool group_many(const QString &name, bool in);
	bool doing_many() const;
	void stop_many();
	/* THE MENU OF WHAT IS DONE TO THOSE TICKED, in order. */
	QStringList many_actions() const;
	/* THE CONTEXT MENU'S WORDS, built in and the program's, in order. */
	QStringList actions() const;

protected:
	bool eventFilter(QObject *watched, QEvent *event) override;

private:
	void open_menu(const QPoint &at); /* at, in the tree's viewport */
	void rebuild();
	/* THE LIST IN PLACE, sec 2355: what each row is to say, the items it stands in by key and in
	 * order, and the shape they were made for. */
	struct shown;
	QList<shown> to_show() const;
	void own_cells(QTreeWidgetItem *item);
	void cells_moved(const QString &machine_or_peer);
	void settle();
	void say_all();
	QHash<QString, QTreeWidgetItem *> m_items;
	QList<QTreeWidgetItem *> m_in_order;
	QStringList m_shape;
	bool m_unsettled = false; /* cells were written, the order and widths not yet */
	QStringList m_order;      /* the machines, in the order their first peers are listed */
	QHash<QString, QList<fzn_estate_row>> m_by_machine;
	void fit_columns();
	/* SEC 2355: finding, and many at once. */
	class fzn_combo_box *m_sort;
	QLineEdit *m_find;
	QPushButton *m_choose_several;
	QWidget *m_many;
	QPushButton *m_many_all, *m_many_none, *m_many_do, *m_many_stop;
	QString m_sorted_out, m_newest;
	bool m_several = false;
	QSet<QString> m_ticked, m_undone;
	std::shared_ptr<std::atomic<bool>> m_many_halt;
	int m_pressed_state = -1;
	std::function<void(const QString &)> m_typed; /* what the line typed is for, where not a machine's setting */
	bool is_sort(const QString &sort, const QString &machine) const;
	bool is_shown(const QString &machine) const;
	bool is_found(const QString &machine) const;
	bool is_older(const fzn_estate_row &r) const;
	void offer_sorts();
	void say_ticked();
	void open_many(const QPoint &global);
	void type_for(const QString &label, const QString &hint, std::function<void(const QString &)> with);
	struct many_act {
		QString text;
		QList<QPair<QString, QString>> values; /* each in words and as it is set; none for an act by itself */
		std::function<void(const QString &value)> act;
	};
	QList<many_act> many_acts();
	struct one_of_many {
		QString machine, name;
		QStringList peers;
		QHash<QString, QStringList> groups; /* by peer */
		bool silent = false;
		QString refused; /* not asked at all, and why */
	};
	typedef std::function<fzn_estate_answer(struct fzn_gui_rpc *, const one_of_many &)> many_fn;
	bool do_many(const QString &text, bool carried, many_fn act);
	void many_landed(const QString &machine, const QString &said, int at, int of, int refused, const QString &text);
	bool flat() const { return m_only || m_several; }
	QString machine_key(const fzn_estate_row &r) const;
	QString machine_state(const QList<fzn_estate_row> &peers) const;
	QString chosen_target() const;
	const fzn_estate_row *chosen_row() const;
	const fzn_estate_row *placed_row() const;
	std::function<void(const QString &, const QString &)> m_on_map;
	std::function<void()> m_on_shown;
	void ask_out(const QPoint &at);
	void read_alone();
	QString well_words() const;
	QSet<QString> device_keys(bool *acting, bool *known) const;
	QString no_one_left_words() const;
	QString machine_name(const QString &machine) const;
	QString acts_as(const fzn_estate_row &r) const;

	struct fzn_gui_rpc *m_rpc; /* refresh's, on the window's thread */
	bool m_can_ask;
	fzn_notebook_view_ask_t m_ask; /* each job's client asks through it */
	void *m_ask_ctx;
	QTimer *m_hold = nullptr;
	QTimer *m_ring_tick = nullptr;
	bool ask_ring(int how); /* 0 no more, 1 ring, 2 ring all the same */
	QSet<QString> m_ring_refused; /* the peers whose last answer was a refusal */
	QString ring_said(const QString &peer, const struct fzn_rpc_ring &r);
	QHash<QString, QString> m_ringing; /* the peer asked, by the row it was asked on */
	QPoint m_hold_at;
	QTreeWidget *m_tree;
	QPushButton *m_machines, *m_peers;
	QLabel *m_status;
	QLabel *m_alone;
	QPushButton *m_alone_put;
	QString m_alone_peer; /* whom m_alone_put puts in charge */
	QHash<QString, QString> m_names; /* each peer's name as last seen, for one marked lost */
	/* DEVICES IN CHARGE WHEN MARKED LOST here: a key marked lost is no longer listed among the
	 * roots standing, though it is still in the set until it is taken out (fuzzypickles,
	 * 2026-12-23), so whether to offer the lower k beside taking it out is noted as it is
	 * marked. */
	QSet<QString> m_in_charge_when_lost;
	/* DEVICES MARKED LOST WHEN NOBODY WAS LEFT IN CHARGE, for the way out (sec 1969): marked
	 * again "since" an earlier time, the mark undoes their putting another device in charge
	 * too, and the person is back where they started (fuzzypickles, 2026-12-24). */
	QSet<QString> m_way_out;
	QList<fzn_estate_row> m_rows;
	QStringList m_columns;
	QHash<QString, QHash<int, QPair<QString, int>>> m_cells;
	QString m_program;
	bool m_peer_view = false, m_allow_all = false, m_only = false;
	QString m_chosen_machine, m_chosen_peer;
	std::function<void(const QString &, const QString &)> m_on_chosen;
	QList<QPair<QString, std::function<void(const QString &, const QString &)>>> m_actions;
	QList<fzn_estate_setting> m_settings;
	QStringList m_action_where; /* beside m_actions: the program each needs, empty for any */
	bool runs_here(const QString &program) const;
	class QLineEdit *m_edit;
	QString m_edit_key;
	/* THE ROW THE EDITOR WAS OPENED FOR, sec 2025, and its name. */
	QString m_edit_machine, m_edit_peer, m_edit_said;
	void edit_moved();
	QStringList chosen_peers() const;
	QString chosen_machine() const;
	QString chosen_target_key() const;
	void apply_sort();
	void grey(class QMenu *menu, QAction *action, const QString &why);
	void join_pasted();
	void join_step_done(const QString &words);

	/* SEC 1992: states, sorting, choices, asked actions, who may not turn off, joining. */
	QHash<QString, QHash<int, int>> m_states;
	int m_sort_column = -1; /* the header's section, -1 the node's order */
	bool m_sort_own = false; /* m_sort_column a program's column, counted from its first */
	Qt::SortOrder m_sort_order = Qt::AscendingOrder;
	QList<fzn_estate_choice> m_choices;
	struct asked_action {
		QString program, text;
		fzn_estate_ask_fn ask;
	};
	QList<asked_action> m_asked_actions;
	struct job;
	QHash<QString, std::shared_ptr<job>> m_jobs; /* by the key asked of, peer or machine */
	QHash<QString, QString> m_answers;           /* what the row says, by the same key */
	std::function<QString(const QString &)> m_turn_off_why_not;
	QWidget *m_join = nullptr;
	QPushButton *m_add_machine = nullptr, *m_join_go = nullptr;
	QLabel *m_join_said = nullptr;
	class QLineEdit *m_join_key = nullptr, *m_join_paste = nullptr, *m_join_answer = nullptr;

	/* SEC 2030: ASKED OFF THE WINDOW'S THREAD. A job's work runs on its thread with a client of
	 * its own and gives back what the window does with what it found. */
	struct life;
	struct hand;
	std::shared_ptr<life> m_life;
	bool m_ask_threads = false;
	static int window_answer(void *ctx, const char *verb, const char *arg, size_t arg_len, uint8_t *reply,
	                         size_t reply_cap, size_t *reply_len);
	typedef std::function<std::function<void()>(struct fzn_gui_rpc *rpc, const std::atomic<bool> &stop)> work_fn;
	bool run(const QString &key, const QString &text, work_fn work);
	void landed(const std::shared_ptr<job> &j, const std::function<void()> &land);
	std::function<void(const QString &, const QString &, const fzn_estate_answer &)> m_on_answered;
	void told(const QString &key, const QString &text, const fzn_estate_answer &answer);
	bool ask_node(const QString &key, const QString &text, const QStringList &settings_of,
	              std::function<fzn_estate_answer(struct fzn_gui_rpc *)> act,
	              std::function<void(fzn_estate_answer *)> then = nullptr);
	void take(const struct fzn_estate_facts &facts);
	void read_settings_later();
	void join_waiting(const QString &words);
	void offer_join();
	/* WHAT THE LAST READ FOUND, so that nothing is asked of the node as a menu opens. */
	bool m_roots_known = false, m_acting = false, m_k_known = false;
	unsigned m_k = 0, m_fewer = 0;
	QSet<QString> m_device_keys, m_roots;
	QHash<QString, QString> m_acts_as;
	QHash<QString, QHash<QString, QString>> m_setting_values; /* by peer, then key */
	QString m_settings_for; /* the machine whose settings were last asked for */
	int (*m_binary)(void *, const uint8_t *, size_t, uint8_t *, size_t, size_t *) = nullptr;
	void *m_binary_ctx = nullptr;
};

#endif /* FZN_GUI_ESTATE_TREE_H */
