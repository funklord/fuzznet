/*
 * gui/later_when.h -- when a line written now is to go, sec 2186: the times most asked for
 * in a menu, and another by its date and time in a row of its own.
 *
 * AS OTHERS HAVE IT: Outlook's "delay delivery" (the oldest) takes a date and a time;
 * Google Messages offers later today, tonight and tomorrow morning first, and Gmail "Monday
 * morning". The menu is opened through the host's hook (menu_exec.h) and the row is in the
 * window, with no calendar popup: either would be a second window, which aborts a Widgets
 * app on Android under TalkBack (sec 1357).
 *
 * Header-only, with no Q_OBJECT.
 */
#ifndef FZN_GUI_LATER_WHEN_H
#define FZN_GUI_LATER_WHEN_H

#include "type_here.h"
#include "compact.h"
#include "menu_exec.h"
#include "plain_label.h"
#include <qtkit/qtkit_announce.h>
#include <qtkit/qtkit_flow_layout.h>
#include <qtkit/qtkit_sheet.h>

#include <QDateEdit>
#include <QDateTime>
#include <QLabel>
#include <QLocale>
#include <QMenu>
#include <QObject>
#include <QPushButton>
#include <QString>
#include <QTimeEdit>
#include <QVBoxLayout>
#include <QVector>
#include <QWidget>

#include <functional>
#include <utility>

/* A MOMENT AHEAD, OR ONE GONE BY, in a sentence: "tomorrow at 08:00"; `first` where it
 * begins one. A weekday is said for the week ahead alone, past days by their date. */
inline QString fzn_due_words(qint64 at_ms, qint64 now_ms, bool first = false)
{
	const QDateTime at = QDateTime::fromMSecsSinceEpoch(at_ms);
	const QDate today = QDateTime::fromMSecsSinceEpoch(now_ms).date();
	const QString time = at.toString(QStringLiteral("HH:mm"));
	const qint64 days = today.daysTo(at.date());

	if (days == 0)
		return first ? QObject::tr("Today at %1").arg(time) : QObject::tr("today at %1").arg(time);
	if (days == 1)
		return first ? QObject::tr("Tomorrow at %1").arg(time) : QObject::tr("tomorrow at %1").arg(time);
	const QString day = days > 1 && days < 7 ? QLocale().dayName(at.date().dayOfWeek())
	                    : QLocale().toString(at.date(), at.date().year() == today.year() ? QStringLiteral("d MMMM")
	                                                                                      : QStringLiteral("d MMMM yyyy"));
	return first ? QObject::tr("%1 at %2", "a day, at a time").arg(day, time) : QObject::tr("on %1 at %2", "a day, at a time").arg(day, time);
}

/* THE TIMES OFFERED: this evening while it is half an hour off, eight in the morning --
 * today's, asked for in the small hours -- and Monday's. */
inline QVector<qint64> fzn_due_offered(qint64 now_ms)
{
	const QDateTime now = QDateTime::fromMSecsSinceEpoch(now_ms);
	const QDate today = now.date(), morning = now.time() < QTime(5, 0) ? today : today.addDays(1);
	const QDate monday = today.addDays(8 - today.dayOfWeek());
	QVector<qint64> out;

	if (now.time() < QTime(19, 30))
		out << QDateTime(today, QTime(20, 0)).toMSecsSinceEpoch();
	out << QDateTime(morning, QTime(8, 0)).toMSecsSinceEpoch();
	if (monday != morning)
		out << QDateTime(monday, QTime(8, 0)).toMSecsSinceEpoch();
	return out;
}

class fzn_later_when : public QWidget {
      public:
	/* `of_one` WHERE IT CHANGES A LINE'S TIME, beside another that chooses what is sent
	 * next's: a screen reader tells their buttons apart. */
	explicit fzn_later_when(QWidget *parent = nullptr, bool of_one = false) : QWidget(parent)
	{
		auto *col = new QVBoxLayout(this);
		auto *row = new qtkit_flow_layout(nullptr, -1, 6, 6);

		fzn_no_margins(col);
		m_said = fzn_plain_label(this);
		m_said->setWordWrap(true);
		m_date = new QDateEdit(this);
		m_date->setDisplayFormat(QStringLiteral("yyyy-MM-dd"));
		m_date->setAccessibleName(tr("The day it is to go"));
		m_time = new QTimeEdit(this);
		m_time->setDisplayFormat(QStringLiteral("HH:mm"));
		m_time->setAccessibleName(tr("The time it is to go"));
		m_set = new QPushButton(tr("Set the time"), this);
		m_set->setAccessibleName(of_one ? tr("Set the time this line goes") : tr("Set the time"));
		m_cancel = new QPushButton(tr("Cancel"), this);
		m_cancel->setAccessibleName(of_one ? tr("Cancel changing its time") : tr("Cancel choosing a time"));
		for (QWidget *w : { (QWidget *)m_date, (QWidget *)m_time, (QWidget *)m_set, (QWidget *)m_cancel })
			row->addWidget(w);
		col->addWidget(m_said);
		col->addLayout(row);
		connect(m_set, &QPushButton::clicked, [this]() { (void)set(QDateTime(m_date->date(), m_time->time())); });
		connect(m_cancel, &QPushButton::clicked, [this]() { close_it(); });
		hide();
	}

	/* The clock, in ms; unset, the system's. For a test. */
	void set_now_ms(qint64 now) { m_now = now; }
	qint64 now_ms() const { return m_now ? m_now : QDateTime::currentMSecsSinceEpoch(); }

	/* ASKED FOR `by`, its menu at `at`: `chosen` told when, once, or never. `from` the time
	 * it has now, put in the row; 0 for none. */
	void ask(QWidget *by, const QPoint &at, qint64 from, std::function<void(qint64 at_ms)> chosen)
	{
		QMenu menu;

		close_it();
		for (qint64 t : fzn_due_offered(now_ms()))
			menu.addAction(fzn_due_words(t, now_ms(), true))->setData((qlonglong)t);
		menu.addSeparator();
		menu.addAction(tr("Another time..."))->setData((qlonglong)0);
		QAction *act = fzn_menu_exec(&menu, by, at);
		if (!act)
			return;
		const qint64 t = act->data().toLongLong();
		if (t) {
			chosen(t);
			return;
		}
		/* THE NEXT WHOLE HOUR, where it has no time ahead of now. */
		const qint64 hour = 3600000;
		const QDateTime was = QDateTime::fromMSecsSinceEpoch(from > now_ms() ? from : (now_ms() / hour + 1) * hour);
		m_chosen = std::move(chosen);
		m_date->setDate(was.date());
		m_time->setTime(was.time());
		m_said->setText(tr("When is it to go?"));
		show();
		fzn_type_here(m_date);
	}
	/* THE ROW'S OWN, SET: false, and said, for one gone by. */
	bool set(const QDateTime &at)
	{
		if (!m_chosen)
			return false;
		if (at.toMSecsSinceEpoch() <= now_ms()) {
			m_said->setText(tr("That time has gone by. Choose one that is still to come."));
			qtkit_announce(this, m_said->text());
			return false;
		}
		const std::function<void(qint64)> chosen = m_chosen;
		close_it();
		chosen(at.toMSecsSinceEpoch());
		return true;
	}
	void close_it()
	{
		m_chosen = nullptr;
		hide();
	}
	QString said() const { return isHidden() ? QString() : m_said->text(); }
	void set_least_height(int px)
	{
		for (QWidget *w : { (QWidget *)m_date, (QWidget *)m_time, (QWidget *)m_set, (QWidget *)m_cancel })
			w->setMinimumHeight(px);
	}

      private:
	qint64 m_now = 0;
	std::function<void(qint64)> m_chosen;
	QLabel *m_said;
	QDateEdit *m_date;
	QTimeEdit *m_time;
	QPushButton *m_set, *m_cancel;
};

#endif /* FZN_GUI_LATER_WHEN_H */
