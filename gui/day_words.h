/*
 * gui/day_words.h -- the day said over a conversation's lines, sec 2154: Today,
 * Yesterday, the weekday within the week, and the date before it, its year only
 * where it is another. In the person's own language and time.
 *
 * Header-only, with no Q_OBJECT.
 */
#ifndef FZN_GUI_DAY_WORDS_H
#define FZN_GUI_DAY_WORDS_H

#include <QDateTime>
#include <QLocale>
#include <QObject>
#include <QString>

inline QString fzn_day_words(const QDate &day, const QDate &today)
{
	const qint64 ago = day.daysTo(today);

	if (ago == 0)
		return QObject::tr("Today");
	if (ago == 1)
		return QObject::tr("Yesterday");
	if (ago > 1 && ago < 7)
		return QLocale().dayName(day.dayOfWeek());
	return QLocale().toString(day, day.year() == today.year() ? QStringLiteral("dddd d MMMM") : QStringLiteral("dddd d MMMM yyyy"));
}

/* THE DAY A MOMENT IS IN, kept while the moments after it are in the same one:
 * a conversation held in tens of thousands of lines asks for a date once a day
 * said, not once a line. */
class fzn_day_of {
      public:
	/* Whether `at_s` is in another day than the one before it. */
	bool moved(qint64 at_s)
	{
		if (m_day.isValid() && at_s >= m_from && at_s < m_to)
			return false;
		m_day = QDateTime::fromSecsSinceEpoch(at_s).date();
		m_from = m_day.startOfDay().toSecsSinceEpoch();
		m_to = m_day.addDays(1).startOfDay().toSecsSinceEpoch();
		return true;
	}
	QDate day() const { return m_day; }

      private:
	QDate m_day;
	qint64 m_from = 0, m_to = 0;
};

#endif /* FZN_GUI_DAY_WORDS_H */
