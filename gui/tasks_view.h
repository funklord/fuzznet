/*
 * THE TASKS, as a widget: fuzznet sec 1644, over sec 1642's `list tasks`.
 *
 * The to-do list: every task not done, the dated by their due day, then
 * the undated newest first -- each row a box and `due Mon 5 Dec  Rent`.
 * "Show done" adds the done after them, ticked. Ticking a row's box marks
 * it done, or not done again (sec 1641, 1652), as does "Mark done" for the
 * chosen row, and the list is read again. A tap elsewhere on a row opens
 * it (sec 1651), handing its note's id to the host, which shows it in the
 * notebook.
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

/* A FINGER'S TARGET, in logical pixels: Android's 48 dp, which Qt's logical
 * pixel is on a phone (FZN_NOTICE_LINE_TOUCH_PX). */
#define FZN_TASKS_BOX_PX 48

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

protected:
	/* THE BOX's FINGER TARGET, sec 1658: a press and release in a row's
	 * first FZN_TASKS_BOX_PX ticks its box, though the box Qt draws is
	 * smaller. */
	bool eventFilter(QObject *watched, QEvent *event) override;

private:
	struct fzn_gui_rpc *m_rpc;
	std::function<void(const QString &)> m_open;

	QCheckBox *m_all;
	QListWidget *m_list;
	QPushButton *m_toggle;
	QLabel *m_status;
	/* THE ROW WHOSE BOX WAS LAST TICKED, and when, sec 1652: the click
	 * that ticked it opens nothing. `m_filling` while the list is made. */
	int m_ticked_row = -1;
	qint64 m_ticked_at = 0;
	bool m_filling = false;
	/* The row a press in the box's target began on, -1 for none. */
	int m_box_press = -1;
	/* THE TASK THIS VIEW LAST MARKED, sec 2025: gone from the list after
	 * it, the next takes its place; gone otherwise, nothing is chosen. */
	QString m_marked_id;
	int row_of(const QString &id) const;
};

#endif /* FZN_GUI_TASKS_VIEW_H */
