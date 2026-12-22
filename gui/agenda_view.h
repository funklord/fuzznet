/*
 * THE AGENDA, as a widget: fuzznet sec 1639, over sec 1637's `list agenda`.
 *
 * A week at a time, Monday first: each day that holds something under its
 * own heading, and under it each occurrence of an event or a task -- its
 * time or "All day", its title -- in order. A repeating meeting is a row
 * each week it falls in. Previous week, This week, Next week move the
 * window. Opening a row hands its note's id to the host, which shows it in
 * the notebook. The one edit made here is Skip this one, sec 1670: the
 * chosen occurrence of a repeating event taken off, the rest kept -- the
 * notebook shows the event, not which of its days was chosen.
 *
 * Times are shown in the local zone, as the host's clock is; the window is
 * the local week, asked of the node as UTC seconds.
 *
 * Through the typed client on the host's ask callback (`rpc_ask.h`).
 * NO Q_OBJECT AND THEREFORE NO moc.
 */
#ifndef FZN_GUI_AGENDA_VIEW_H
#define FZN_GUI_AGENDA_VIEW_H

#include "notebook_view.h"

#include <QDate>
#include <QString>
#include <QStringList>
#include <QWidget>

#include <functional>

class QLabel;
class QListWidget;
class QPushButton;
struct fzn_gui_rpc;

/* AN OCCURRENCE FROM A CALENDAR OUTSIDE FUZZNET, sec 1933: a phone's own, read by its host from
 * the platform, held nowhere here and shown read-only. Seconds since 1970; `calendar` the name
 * the platform gives it. */
struct fzn_outside_event {
	qint64 start = 0, end = 0;
	bool all_day = false;
	QString title, calendar;
};

class fzn_agenda_view : public QWidget {
public:
	fzn_agenda_view(fzn_notebook_view_ask_t ask, void *ask_ctx, QWidget *parent = nullptr);
	~fzn_agenda_view() override;

	/* The host's: a row opened, by its note's id. */
	void set_open(std::function<void(const QString &id)> open) { m_open = std::move(open); }
	/* THE HOST'S TOO, sec 1933: a phone's own calendars, asked for each week shown, from and to
	 * as the node is; shown among fuzznet's by their times, with their calendar's name, and
	 * neither opened, skipped nor changed here -- they are changed where they are kept. */
	void set_outside(std::function<QList<fzn_outside_event>(qint64 from, qint64 to)> read) { m_outside = std::move(read); }

	/* The week holding `day`, from its Monday; whether the node answered. */
	bool show_week(const QDate &day);
	/* Ask again for the week shown. */
	bool refresh();
	bool previous_week();
	bool next_week();
	bool this_week();
	/* WHAT A PERSON DOES, public because a headless test cannot
	 * double-click: open the row at `row` of `rows()`; whether it was one. */
	bool open_row(int row);
	/* SKIP THIS ONE, sec 1670: the occurrence at `row` of a repeating event
	 * left out by the node; whether it was. A task's row, a birthday's or
	 * a heading skips nothing, and the node refuses an event that does not
	 * repeat, said in the status line. */
	bool skip_row(int row);
	/* CHANGE THIS ONE, sec 1684: the occurrence at `row` made an event of
	 * its own by the node, standing in for it, and opened as a row is so
	 * it can be edited; whether it was. Offered as Skip is. */
	bool change_row(int row);
	/* CHANGE THIS AND LATER, sec 1685: the series split at the occurrence
	 * at `row`, the later ones a series of their own opened to be edited;
	 * whether it was. Offered as Skip is; the node refuses the first
	 * occurrence, which is every one. */
	bool change_later_row(int row);

	/* WHAT IS ON SCREEN: the week's heading, each line of the list -- a day's
	 * heading, or "TIME  TITLE" -- and the status line. */
	QString week() const;
	QStringList rows() const;
	QString status() const;

private:
	/* Both of the above: the node's new event opened, or its refusal
	 * said. */
	bool make_from_row(int row, bool later);

	struct fzn_gui_rpc *m_rpc;
	std::function<void(const QString &)> m_open;
	std::function<QList<fzn_outside_event>(qint64, qint64)> m_outside;
	QDate m_monday;

	QLabel *m_week;
	QPushButton *m_previous;
	QPushButton *m_today;
	QPushButton *m_next;
	QPushButton *m_skip;
	QPushButton *m_change;
	QPushButton *m_change_later;
	QListWidget *m_list;
	QLabel *m_status;
};

#endif /* FZN_GUI_AGENDA_VIEW_H */
