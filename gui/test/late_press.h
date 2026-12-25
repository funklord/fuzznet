/*
 * A PRESS HEARD LATE (sec 2079), as qtkit 52cc439 gives a list a finger's: the
 * window hears it as it is made, the list half a second later with the same
 * timestamp. Held still until a second after it was made, then let go; whether
 * `opened` held before the release is returned. A hold of 600 ms counted from
 * the press's making opens by then; one counted from its arrival would open at
 * 1.1 s, after the release had stopped it. A mouse's press, which every qtkit
 * passes as it is, so the check is the same at either.
 */
#ifndef FZN_GUI_TEST_LATE_PRESS_H
#define FZN_GUI_TEST_LATE_PRESS_H

#include <QAbstractScrollArea>
#include <QApplication>
#include <QElapsedTimer>
#include <QMouseEvent>
#include <QObject>
#include <QWidget>
#include <QWindow>

#include <functional>

/* Keeps the first press from the viewport, as qtkit holds a finger's back. */
class fzn_test_hold_back : public QObject {
public:
	using QObject::QObject;

protected:
	bool eventFilter(QObject *, QEvent *event) override
	{
		if (m_armed && event->type() == QEvent::MouseButtonPress) {
			m_armed = false;
			return true;
		}
		return false;
	}

private:
	bool m_armed = true;
};

inline bool fzn_test_late_hold(QAbstractScrollArea *area, const QPoint &at, const std::function<bool()> &opened)
{
	static quint64 clock = 5000000;
	QWidget *on = area->viewport();
	QWidget *top = on->window();
	QWindow *window = top->windowHandle();
	if (!window)
		return false;
	clock += 5000;
	const quint64 made = clock;
	const QPointF global = on->mapToGlobal(QPointF(at));
	const QPointF in_window = QPointF(on->mapTo(top, at));
	fzn_test_hold_back held_back;
	on->installEventFilter(&held_back);
	QMouseEvent down(QEvent::MouseButtonPress, in_window, global, global, Qt::LeftButton, Qt::LeftButton,
	                 Qt::NoModifier);
	down.setTimestamp(made);
	QElapsedTimer since;
	since.start();
	QApplication::sendEvent(window, &down);
	on->removeEventFilter(&held_back);
	while (since.elapsed() < 500)
		QApplication::processEvents(QEventLoop::AllEvents, 20);
	QMouseEvent late(QEvent::MouseButtonPress, QPointF(at), global, global, Qt::LeftButton, Qt::LeftButton,
	                 Qt::NoModifier);
	late.setTimestamp(made);
	QApplication::sendEvent(on, &late);
	while (since.elapsed() < 1000 && !opened())
		QApplication::processEvents(QEventLoop::AllEvents, 20);
	const bool was = opened();
	QMouseEvent up(QEvent::MouseButtonRelease, QPointF(at), global, global, Qt::LeftButton, Qt::NoButton,
	               Qt::NoModifier);
	up.setTimestamp(made + (quint64)since.elapsed());
	QApplication::sendEvent(on, &up);
	QApplication::processEvents();
	return was;
}

#endif
