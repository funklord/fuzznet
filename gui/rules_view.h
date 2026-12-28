/*
 * WHO MAY DO WHAT ON ALL ONE'S MACHINES, as a widget: fuzznet sec 1872, the estate's rules of
 * sec 1871. Each is a line in words -- "alice may look at everything on every machine" --
 * ended by a button; and one is made by a name, what they may, where, and for how long.
 *
 * ONE PLACE FOR ALL OF THEM, where `visitors_view.h` is of the machine in hand: it carries
 * this beneath, and a program may host it by itself.
 *
 * Through the typed client on the host's ask callback (`rpc_ask.h`).
 * NO Q_OBJECT AND THEREFORE NO moc.
 */
#ifndef FZN_GUI_RULES_VIEW_H
#define FZN_GUI_RULES_VIEW_H

#include "notebook_view.h"

#include <QHash>
#include <QList>
#include <QPair>
#include <QString>
#include <QStringList>
#include <QWidget>

#define FZN_RULES_VIEW_STILL 4

class QComboBox;
class QLabel;
class QLineEdit;
class QListWidget;
class QPushButton;
struct fzn_gui_rpc;

class fzn_rules_view : public QWidget {
public:
	fzn_rules_view(fzn_notebook_view_ask_t ask, void *ask_ctx, QWidget *parent = nullptr);
	~fzn_rules_view() override;

	/* A PROGRAM'S OWN PART, as `fzn_visitors_view::offer`: what somebody may is then of
	 * `subjects`, called `label`, or of everything. */
	void offer(const QStringList &subjects, const QString &label);

	/* Read everything afresh. Whether the node answered. */
	bool refresh();
	int count() const; /* rules there are */
	/* Whether the node knows of rules: one of before them does not. */
	bool known() const { return m_known; }

	/* WHAT A PERSON DOES, public because a headless test cannot click. `who` a contact's
	 * name, who then comes as themselves, or a name to log in by; `level` 1 to look, 2 to
	 * use, 3 to manage, 0 to take away; `where` an entry of `places`, 0 for every machine; `seconds` 0 for
	 * good. What to give one with a password is `given`, shown until the next. */
	/* `level` FZN_RPC_RULE_*, or one of them and FZN_RULES_VIEW_STILL for an exception to what
	 * a rule of nothing takes away (sec 1935). */
	bool let_in(const QString &who, int level, int where = 0, qint64 seconds = 0);
	/* WHERE THE RULES START FROM, sec 1888: FZN_RPC_RULE_FROM_*. To start from nothing, this
	 * person is given everything first where nothing gives it them. */
	bool start_from(int from);
	/* ONE MORE IN A GROUP, sec 1892, by a contact's name or a name to log in by, or a
	 * principal as a rule names one; `end` of its row takes them out. */
	bool put_in_group(const QString &who, const QString &group);
	int from() const;
	bool end(int row);
	QString given() const;

	QStringList rules() const; /* as shown */
	QStringList places() const;
	QString status() const;

private:
	bool fail();
	QString machine_called(const QString &digits) const;
	int place_chosen() const;

	struct fzn_gui_rpc *m_rpc;
	QListWidget *m_rules;
	QPushButton *m_end;
	QLineEdit *m_who, *m_group;
	QComboBox *m_from, *m_level, *m_what, *m_where, *m_until;
	QPushButton *m_let, *m_copy, *m_put;
	QLabel *m_none, *m_given, *m_status;
	bool m_known = false;
	QStringList m_subjects;
	QString m_label, m_for_them, m_self;
	QHash<QString, QString> m_names;		/* contacts', by their principal */
	QList<QPair<QString, QString>> m_machines;	/* digits, name */
};

#endif /* FZN_GUI_RULES_VIEW_H */
