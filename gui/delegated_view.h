/*
 * Work any of a person's machines may do, as a widget other software hosts:
 * fuzznet sec 2212's tasks. Work is stated once; the best machine there is does
 * it, and the next one where that fails.
 *
 * NOT gui/tasks_view.h, which is the to-do list out of the notes. Here the
 * person is spoken to of "work" and never of tasks, so that the two are not
 * taken for each other.
 *
 * A ROW A PIECE OF WORK: its name, how it stands in a sentence, when it is next.
 * The chosen one has beside it, or in the list's place at a phone's width, what
 * was stated in sentences, and who does it in which order and why the rest may
 * not; and it is done again, changed or dropped there.
 *
 * NEW WORK IS STATED IN A FORM of its own that asks for its name and all nine
 * things fuzznet cannot know, none with a value to begin with, each marked until
 * it is said. The operations and facts the machines do publish are offered.
 * What is typed is asked of the node as a plan while it is typed: who would do
 * it is seen before it is stated, and what the node finds wrong stands at the
 * field it is about.
 *
 * refresh() asks for the list, and for one plan: the chosen work's, or that of
 * what is typed while the form is open. Cheap enough for a host to call on every
 * event, or every few seconds. The calls are binary only (local/rpc.h's
 * fzn_rpc_task_*): a host gives fzn_notebook_view_socket_ask, and a test
 * answer_binary(). NO Q_OBJECT AND THEREFORE NO moc.
 */
#ifndef FZN_GUI_DELEGATED_VIEW_H
#define FZN_GUI_DELEGATED_VIEW_H

#include "notebook_view.h"
#include "press_again.h"

#include <QHash>
#include <QList>
#include <QString>
#include <QStringList>
#include <QWidget>

struct fzn_gui_rpc;
struct fzn_delegated_plan;
class fzn_delegated_form;
class QLabel;
class QPushButton;
class QStackedWidget;
class QTableWidget;

class fzn_delegated_view : public QWidget {
public:
	fzn_delegated_view(fzn_notebook_view_ask_t ask, void *ask_ctx, QWidget *parent = nullptr);
	~fzn_delegated_view() override;

	/* The node's binary messages answered by `answer`, for a host with a way of its own. */
	void answer_binary(int (*answer)(void *ctx, const uint8_t *msg, size_t len, uint8_t *reply, size_t reply_cap,
	                                 size_t *reply_len),
	                   void *ctx);

	/* Ask for all the work there is and show it. Whether the node answered. */
	bool refresh();

	/* WHAT A PERSON DOES, public because a headless test cannot click: a row
	 * chosen, -1 for none; the chosen work done again now, or dropped. Whether
	 * the node took it. */
	void select(int row);
	bool again();
	bool drop();
	/* THE FORM: opened empty, or with the chosen work's words to change; closed,
	 * what is typed staying for the next time; what is typed asked of the node,
	 * whether it could be stated as it is; and stated. */
	void open_new();
	void open_change();
	void close_form();
	bool check();
	bool state();

	/* WHAT IS ON SCREEN: each row as "NAME: HOW IT STANDS"; what the chosen work
	 * says and its plan; the form's; the status line. */
	QStringList rows() const;
	QString statement() const;
	QString plan() const;
	QString form_plan() const;
	QString status() const;

	/* ON A PHONE'S WIDTH: the list or the chosen work, one at a time, and the
	 * form in one column. A host that knows its layout pins it. */
	void set_narrow(bool narrow);

protected:
	void resizeEvent(class QResizeEvent *event) override;

private:
	struct work {
		QString name, text, by, said, undone;
		int state;
		qint64 since_ms, next_ms;
		quint32 able, tried;
	};
	const work *chosen() const;
	const work *named(const QString &name) const;
	QString stands(const work &w) const;
	void ask_names(const QStringList &keys);
	QString host(const QString &key) const;
	fzn_delegated_plan ask_plan(const QString &name, const QString &text);
	void show_chosen(bool ask);
	void lay_narrow(bool narrow);
	void place_parts();
	void size_columns();
	void open_form();

	struct fzn_gui_rpc *m_rpc;
	bool m_narrow = false, m_narrow_pinned = false, m_filling = false;
	QList<work> m_work;
	QStringList m_shown; /* each row's words, a row made again only where they changed */
	QString m_chosen;
	/* THE MACHINES' NAMES by their keys' first 16 digits, asked again for one not
	 * asked of before, or once they are old. */
	QHash<QString, QString> m_names;
	QStringList m_named_for;
	qint64 m_named_at = 0;

	QStackedWidget *m_pages;
	QWidget *m_list_box, *m_detail;
	QTableWidget *m_table;
	QPushButton *m_new, *m_refresh, *m_back, *m_again, *m_change, *m_drop;
	QLabel *m_name, *m_how, *m_statement, *m_plan_head, *m_plan, *m_status;
	fzn_delegated_form *m_form;
	fzn_press_again m_drop_again, m_again_again, m_state_again, m_change_again;
};

#endif /* FZN_GUI_DELEGATED_VIEW_H */
