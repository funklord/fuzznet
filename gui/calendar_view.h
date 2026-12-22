/*
 * THE CALENDAR, as a widget: fuzznet sec 1654, over sec 1637's `list
 * agenda`, a month at a time.
 *
 * A month's grid, Monday first, each day that holds something in bold; a
 * day chosen lists under the grid what it holds -- each event, task and
 * birthday, its time or "All day", its title -- as the agenda lists a
 * day. Something lasting several days marks each of them. Turning the
 * month asks the node for that month; choosing a day in it asks nothing.
 * The month is turned by Previous month, This month and Next month under
 * its name -- not by Qt's own bar, whose menu would abort the app on a
 * phone under TalkBack (sec 1680).
 * Opening a row hands its note's id to the host, which shows it in the
 * notebook; this view edits nothing.
 *
 * Times are local, as the host's clock is; the month is the local month,
 * asked of the node as UTC seconds.
 *
 * Through the typed client on the host's ask callback (`rpc_ask.h`).
 * NO Q_OBJECT AND THEREFORE NO moc.
 */
#ifndef FZN_GUI_CALENDAR_VIEW_H
#define FZN_GUI_CALENDAR_VIEW_H

#include "agenda_view.h" /* fzn_outside_event */
#include "notebook_view.h"

#include <QDate>
#include <QList>
#include <QString>
#include <QStringList>
#include <QWidget>

#include <functional>

class QCalendarWidget;
class QLabel;
class QListWidget;
class QPushButton;
struct fzn_gui_rpc;

class fzn_calendar_view : public QWidget {
public:
	fzn_calendar_view(fzn_notebook_view_ask_t ask, void *ask_ctx, QWidget *parent = nullptr);
	~fzn_calendar_view() override;

	/* The host's: a row opened, by its note's id. */
	void set_open(std::function<void(const QString &id)> open) { m_open = std::move(open); }
	/* A PHONE'S OWN CALENDARS, sec 1933, as the agenda takes them: asked for each month shown,
	 * its days marked and its rows listed with their calendar's name, opened by nobody here. */
	void set_outside(std::function<QList<fzn_outside_event>(qint64 from, qint64 to)> read) { m_outside = std::move(read); }
	/* The host's, sec 1682: "New event on this day" pressed, with the day
	 * chosen -- the host knows which calendar to make it in, and makes it
	 * there (`fzn_notebook_view::new_event(summary, day)`). The button is
	 * shown once this is set. */
	void set_new_event(std::function<void(const QDate &day)> made);
	/* WHAT A PERSON DOES: New event on this day; whether the host took it. */
	bool new_event();

	/* The month holding `day`, `day` chosen in it; whether the node
	 * answered. */
	bool show_day(const QDate &day);
	bool previous_month();
	bool next_month();
	bool this_month();
	/* The month shown, by name: "January 2030". */
	QString month() const;
	/* Ask again for the month shown, the chosen day kept. */
	bool refresh();
	/* WHAT A PERSON DOES, public because a headless test cannot tap: open
	 * the row at `row` of `rows()`; whether it was one. */
	bool open_row(int row);

	/* WHAT IS ON SCREEN: the day chosen, the days of the month in bold,
	 * each line under the grid -- "TIME  TITLE" -- and the status line. */
	QDate chosen() const;
	QList<QDate> marked() const;
	QStringList rows() const;
	QString status() const;

protected:
	/* A DAY AS TALL AS A FINGER on a phone, sec 1748. */
	void resizeEvent(class QResizeEvent *event) override;

private:
	struct item {
		qint64 start, end;
		bool all_day;
		bool cancelled;
		int type; /* -1 for one of a phone's own, sec 1933 */
		QString id, title, calendar;
	};

	void fill_day();
	/* The local days `it` falls on, within the month shown. */
	QList<QDate> days_of(const item &it) const;

	struct fzn_gui_rpc *m_rpc;
	std::function<void(const QString &)> m_open;
	std::function<QList<fzn_outside_event>(qint64, qint64)> m_outside;
	std::function<void(const QDate &)> m_new_event;
	QDate m_first;
	QList<item> m_items;
	QList<QDate> m_marked;
	QString m_more; /* "N of M shown", or empty */
	bool m_filling = false;

	QCalendarWidget *m_month;
	QLabel *m_heading;
	QPushButton *m_previous;
	QPushButton *m_this;
	QPushButton *m_next;
	QPushButton *m_new;
	QListWidget *m_list;
	QLabel *m_status;
};

#endif /* FZN_GUI_CALENDAR_VIEW_H */
