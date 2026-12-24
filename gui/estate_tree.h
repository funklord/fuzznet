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
 */
#ifndef FZN_GUI_ESTATE_TREE_H
#define FZN_GUI_ESTATE_TREE_H

#include "notebook_view.h"
#include "../local/estate.h" /* the rows in C, for a program with no Qt Widgets */

#include <QHash>
#include <QList>
#include <QSet>
#include <QString>
#include <QStringList>
#include <QWidget>

#include <functional>

struct fzn_gui_rpc;
class QLabel;
class QPushButton;
class QTreeWidget;
class QTreeWidgetItem;
class QTimer;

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
};

class fzn_estate_tree : public QWidget {
public:
	fzn_estate_tree(fzn_notebook_view_ask_t ask, void *ask_ctx, QWidget *parent = nullptr);
	~fzn_estate_tree() override;

	/* Fetch the rows through the node and show them: whether it answered. */
	bool refresh();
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
	/* EACH SETTING'S LABEL, built in and the program's, in order. */
	QStringList settings() const;
	/* ON THE CHOSEN MACHINE: what `key` is, read from its peers (the first that sets it), empty
	 * for none; and set on every peer of it, the empty value taking it away. Whether every peer
	 * took it. */
	QString setting(const QString &key) const;
	bool set_setting(const QString &key, const QString &value);

	/* WHAT A PERSON DOES, public because a headless test cannot click. */
	void choose(const QString &machine_or_peer); /* empty for "All machines", where that row is shown */
	bool keep_up(qint64 seconds); /* hold the chosen machine */
	bool let_go();                /* let go this peer's hold on it */
	bool turn(bool on);           /* the plain switch, sec 1827 */
	/* THE CHOSEN MACHINE LOST OR STOLEN, on this device (sec 1831): since
	 * `ago_s` seconds ago, 0 for keeping all it did but what removed this
	 * device, or with none of it kept. And found again. */
	bool mark_lost(qint64 ago_s, bool keep_nothing = false);
	bool mark_found();
	/* AND ONE THAT WILL NOT TURN UP, marked already: taken out for every device of this
	 * user's, its standing with it, at the line it was marked at (sec 1869). For good.
	 * `lower_to`, where not 0, asked beside it as how many of those in charge a change takes
	 * from then on (sec 1937's offer). */
	bool take_out(unsigned lower_to = 0);
	/* THE LOWER k TO OFFER beside taking the chosen out, where it is in charge and losing one
	 * more after it would leave nobody able to change who is: 0 for none. */
	unsigned lower_offered() const;
	/* WHETHER `row`'s DEVICE IS IN CHARGE, by the key it acts as (sec 1949) among the roots. */
	bool in_charge(const fzn_estate_row *row) const;

	/* THE ONLY DEVICE IN CHARGE, said under the list while another could still be put in
	 * charge (fuzzypickles' walk of the day something goes wrong, item 4): its words, empty
	 * when nothing is said; whom the button beside them would put in charge, empty for none
	 * (where this device is not the one in charge, it is done there); and that done. */
	QString alone_said() const;
	QString alone_offered() const;
	bool put_in_charge();

	/* WHAT IS ON SCREEN: each top row, and its children indented by two
	 * spaces, as "NAME | STATE | ALARMS"; and the status line. */
	QStringList lines() const;
	QString status() const;
	/* THE CONTEXT MENU'S WORDS, built in and the program's, in order. */
	QStringList actions() const;

protected:
	bool eventFilter(QObject *watched, QEvent *event) override;

private:
	void open_menu(const QPoint &at); /* at, in the tree's viewport */
	void rebuild();
	void fit_columns();
	QString machine_key(const fzn_estate_row &r) const;
	QString machine_state(const QList<fzn_estate_row> &peers) const;
	QString chosen_target() const;
	const fzn_estate_row *chosen_row() const;
	void ask_lost(const QPoint &at);
	void ask_out(const QPoint &at);
	void read_alone();
	QSet<QString> device_keys(bool *acting, bool *known) const;
	QString no_one_left_words() const;
	QString machine_name(const QString &machine) const;
	QString acts_as(const fzn_estate_row &r) const;

	struct fzn_gui_rpc *m_rpc;
	bool m_can_ask;
	QTimer *m_hold = nullptr;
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
	QStringList chosen_peers() const;
};

#endif /* FZN_GUI_ESTATE_TREE_H */
