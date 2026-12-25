/*
 * HOW LONG AGO A PRESS WAS MADE (sec 2079): by when its window heard it, not
 * when the widget does. A finger's press may reach a list late -- qtkit gives
 * a row its press only as the finger lifts or once it has been still for half
 * a second -- with the finger's own time on it, and a hold counted from its
 * arrival opened the menu half a second after the hold's time. The window
 * hears every press as it comes; each is kept with the time it was heard, by
 * its timestamp, and a press reaching a widget later is matched by that.
 * Event timestamps are on no clock a program can read, so the window's own
 * hearing is the clock. A press no window heard -- one a program sent -- is
 * new.
 */
#ifndef FZN_GUI_PRESS_AGE_H
#define FZN_GUI_PRESS_AGE_H

#include <QApplication>
#include <QElapsedTimer>
#include <QEvent>
#include <QMouseEvent>
#include <QObject>
#include <QPointer>

class fzn_press_clock : public QObject {
public:
	explicit fzn_press_clock(QObject *parent) : QObject(parent) { m_clock.start(); }

	/* Milliseconds since the window heard the press `timestamp` names, 0
	 * for one it did not hear. */
	qint64 age_ms(quint64 timestamp) const
	{
		for (const heard &h : m_heard)
			if (timestamp && h.at == timestamp)
				return m_clock.elapsed() - h.when;
		return 0;
	}

protected:
	bool eventFilter(QObject *watched, QEvent *event) override
	{
		const QEvent::Type t = event->type();
		if (watched->isWindowType() && (t == QEvent::MouseButtonPress || t == QEvent::MouseButtonDblClick)) {
			const quint64 at = static_cast<const QMouseEvent *>(event)->timestamp();
			/* Heard again -- each widget's window, or a second press of
			 * a double click -- it keeps the first hearing. */
			if (at && !known(at)) {
				m_heard[m_next] = heard{ at, m_clock.elapsed() };
				m_next = (m_next + 1) % (int)(sizeof m_heard / sizeof m_heard[0]);
			}
		}
		return false;
	}

private:
	struct heard {
		quint64 at = 0;
		qint64 when = 0;
	};
	bool known(quint64 at) const
	{
		for (const heard &h : m_heard)
			if (h.at == at)
				return true;
		return false;
	}
	/* The last few: a press is late by half a second at most, and a
	 * person makes few in that time. */
	heard m_heard[8];
	int m_next = 0;
	QElapsedTimer m_clock;
};

/* The one clock, watching every window from the first view that asks. */
inline fzn_press_clock *fzn_press_clock_get()
{
	static QPointer<fzn_press_clock> one;
	if (!one && qApp) {
		one = new fzn_press_clock(qApp);
		qApp->installEventFilter(one);
	}
	return one;
}

/* What is left of a hold of `hold_ms` begun by `press`: all of it for a press
 * heard as it was made, less the time it took to arrive for one heard late,
 * never below 0. */
inline int fzn_hold_left_ms(const QMouseEvent *press, int hold_ms)
{
	const fzn_press_clock *clock = fzn_press_clock_get();
	const qint64 age = clock ? clock->age_ms(press->timestamp()) : 0;
	return age >= hold_ms ? 0 : hold_ms - (int)age;
}

#endif
