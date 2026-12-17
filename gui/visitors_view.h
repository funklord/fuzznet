/*
 * WHO MAY LOG IN TO CONFIGURE THIS MACHINE, as a widget: fuzznet sec 1835. The
 * owner's side of `connect_view.h`'s "Another machine...".
 *
 * One switch, off as it comes: people with a login may configure this machine.
 * On, it shows what to give them -- the machine's code, as text and as a QR
 * code -- and who they are: each login kept for this, ticked where that person
 * may do everything and unticked where only what the settings
 * `visit/permit/SUBJECT` grant. And who is in now, each put out by a button.
 *
 * A PROGRAM'S OWN SETTINGS, sec 1840: a window that configures one program says
 * so by `offer`, and each login is then given nothing, a look, changes, or
 * everything on the machine, by a choice beneath the list instead of a tick.
 *
 * THE LOGINS THEMSELVES are the logins view's (`logins_view.h`), for the word
 * this view names: kept apart from the wifi's, so that a guest's password for
 * the one is none for the other.
 *
 * Through the typed client on the host's ask callback (`rpc_ask.h`).
 * NO Q_OBJECT AND THEREFORE NO moc.
 */
#ifndef FZN_GUI_VISITORS_VIEW_H
#define FZN_GUI_VISITORS_VIEW_H

#include "notebook_view.h"
#include "press_again.h"

#include <QHash>
#include <QString>
#include <QStringList>
#include <QWidget>

class QCheckBox;
class QComboBox;
class QLabel;
class QLineEdit;
class QListWidget;
class QPushButton;
class fzn_qr_view;
class fzn_rules_view;
struct fzn_gui_rpc;

class fzn_visitors_view : public QWidget {
public:
	fzn_visitors_view(fzn_notebook_view_ask_t ask, void *ask_ctx, QWidget *parent = nullptr);
	~fzn_visitors_view() override;

	/* GRANT `subject`, a program's procedure, as `label` names it to a person:
	 * "your arrays", "its network". Said once, before the first refresh. A program
	 * that answers by several names them all, as one of them alone is of no use:
	 * a level is given of every one (sec 1847). */
	void offer(const QString &subject, const QString &label);
	void offer(const QStringList &subjects, const QString &label);

	/* Read everything afresh. Whether the node answered. */
	bool refresh();

	/* WHAT A PERSON DOES, public because a headless test cannot click. The
	 * door opened for the logins of `audience`, or shut, which puts out
	 * whoever is in. */
	bool open(const QString &audience);
	bool shut();
	/* Row `row` of the logins given everything, or only what is granted. */
	bool allow_all(int row, bool all);
	/* With a program offered: row `row` of the logins given `level`, 0 nothing, 1
	 * a look at it, 2 changes to it, 3 everything on the machine. */
	bool allow(int row, int level);
	/* SOMEBODY LET IN BY NAME, sec 1847: their login made, a look at the program
	 * offered given, and a password if they have none. What to give them is
	 * `given`, which its button copies: shown until the next is let in, and kept
	 * nowhere. */
	bool let_in(const QString &name);
	QString given() const;
	/* A CONTACT LET IN, by their own key and with no password: row `row` of the
	 * contacts offered, those without a login here yet. */
	bool let_contact(int row);
	QStringList contacts() const;
	/* ANOTHER CODE, every one given before good for nothing: the first press says
	 * so, the second does it. */
	bool another_code();
	/* WHERE SOMEBODY OUTSIDE FINDS THIS MACHINE, "HOST PORT", sec 1850, empty for its
	 * own address: the code says it. `where` is what is shown of that. */
	bool reached_at(const QString &where);
	QString where() const;
	/* Row `row` of who is in. */
	bool put_out(int row);

	/* WHAT HOLDS ON EVERY MACHINE, sec 1872, beneath what is this one's. */
	fzn_rules_view *rules() const { return m_rules; }
	QString by_rule() const;

	bool is_open() const;
	QString code() const;
	QStringList logins() const;   /* "[x] alice", "[ ] bob"; offered, as shown */
	QStringList visitors() const; /* as shown */
	QString status() const;

private:
	bool fail();
	QString named(const QString &principal) const;
	bool level_set(const QString &principal, int level);

	struct fzn_gui_rpc *m_rpc;
	QCheckBox *m_open;
	QWidget *m_box;
	QLineEdit *m_audience;
	QLineEdit *m_code;
	QPushButton *m_copy, *m_another;
	QLabel *m_where;
	QLineEdit *m_outside;
	fzn_press_again m_again;
	fzn_qr_view *m_qr;
	QLabel *m_who_label;
	QListWidget *m_logins;
	QComboBox *m_level;
	QStringList m_subjects;
	QString m_label;
	QLineEdit *m_new;
	QPushButton *m_let, *m_give;
	QLabel *m_given;
	QString m_for_them;
	QComboBox *m_contacts;
	QHash<QString, QString> m_names; /* contacts', by their principal */
	QLabel *m_in_label;
	QListWidget *m_in;
	QPushButton *m_out;
	QLabel *m_status;
	QLabel *m_rules_in;	/* that the door is open by a rule, where it says shut */
	fzn_rules_view *m_rules;
};

#endif /* FZN_GUI_VISITORS_VIEW_H */
