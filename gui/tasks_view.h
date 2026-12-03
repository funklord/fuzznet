/*
 * THE TASKS, as a widget: fuzznet sec 1644, over sec 1642's `list tasks`.
 *
 * The to-do list: every task not done, the dated by their due day, then
 * the undated newest first -- each row `[ ] due Mon 5 Dec  Rent`. "Show
 * done" adds the done after them, `[x]`. "Mark done" marks the chosen row
 * done, or not done again (sec 1641), and the list is read again. Opening
 * a row hands its note's id to the host, which shows it in the notebook.
 *
 * Due days are shown in the local zone; the node gives each as its
 * midnight in the host's zone (`fzn_task_due`).
 *
 * Through the typed client on the host's ask callback (`rpc_ask.h`).
 * NO Q_OBJECT AND THEREFORE NO moc.
 */
#ifndef FZN_GUI_TASKS_VIEW_H
#define FZN_GUI_TASKS_VIEW_H

#include "notebook_view.h"

#include <QString>
#include <QStringList>
#include <QWidget>

#include <functional>

class QCheckBox;
class QLabel;
class QListWidget;
class QPushButton;
struct fzn_gui_rpc;

class fzn_tasks_view : public QWidget {
public:
	fzn_tasks_view(fzn_notebook_view_ask_t ask, void *ask_ctx, QWidget *parent = nullptr);
	~fzn_tasks_view() override;

	/* The host's: a row opened, by its note's id. */
	void set_open(std::function<void(const QString &id)> open) { m_open = std::move(open); }

	/* Ask again; whether the node answered. */
	bool refresh();
	/* The done shown too, or not. */
	bool show_done(bool all);
	/* WHAT A PERSON DOES, public because a headless test cannot
	 * double-click: open the row at `row` of `rows()`, or mark it done --
	 * or not done again where it is done; whether the node took it. */
	bool open_row(int row);
	bool toggle_row(int row);

	/* WHAT IS ON SCREEN: each row, `[ ] WHEN  TITLE`, and the status line. */
	QStringList rows() const;
	QString status() const;

private:
	struct fzn_gui_rpc *m_rpc;
	std::function<void(const QString &)> m_open;

	QCheckBox *m_all;
	QListWidget *m_list;
	QPushButton *m_toggle;
	QLabel *m_status;
};

#endif /* FZN_GUI_TASKS_VIEW_H */
