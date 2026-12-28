/*
 * A FINGER HELD ON A ROW (sec 2079), as a phone has it: qtkit keeps its press
 * from the list until it has been still for half a second, and says then for how
 * long it had been down. Held until a second after it was put down, then
 * lifted; whether `opened` held before the lift is returned. A hold of 600 ms
 * counted from the finger opens by then; one counted from the press's arrival
 * would at 1.1 s, after the lift had stopped it.
 *
 * The events go to the window as Qt makes them of a touch, marked as a
 * finger's, so what holds the press back is qtkit itself (sec 2176).
 */
#ifndef FZN_GUI_TEST_LATE_PRESS_H
#define FZN_GUI_TEST_LATE_PRESS_H

#include <QAbstractScrollArea>
#include <QApplication>
#include <QElapsedTimer>
#include <QMouseEvent>
#include <QWidget>
#include <QWindow>

#include <functional>

#include <qtkit/qtkit_finger.h>

inline bool fzn_test_late_hold(QAbstractScrollArea *area, const QPoint &at, const std::function<bool()> &opened)
{
	static quint64 clock = 5000000;
	QWidget *on = area->viewport();
	QWidget *top = on->window();
	QWindow *window = top->windowHandle();
	if (!window)
		return false;
	qtkit_scroll_by_finger(area);
	clock += 5000;
	const quint64 made = clock;
	const QPointF global = on->mapToGlobal(QPointF(at));
	const QPointF in_window = QPointF(on->mapTo(top, at));
	QMouseEvent down(QEvent::MouseButtonPress, in_window, in_window, global, Qt::LeftButton, Qt::LeftButton,
	                 Qt::NoModifier, Qt::MouseEventSynthesizedByQt);
	down.setTimestamp(made);
	QElapsedTimer since;
	since.start();
	QApplication::sendEvent(window, &down);
	while (since.elapsed() < 1000 && !opened())
		QApplication::processEvents(QEventLoop::AllEvents, 20);
	const bool was = opened();
	QMouseEvent up(QEvent::MouseButtonRelease, in_window, in_window, global, Qt::LeftButton, Qt::NoButton,
	               Qt::NoModifier, Qt::MouseEventSynthesizedByQt);
	up.setTimestamp(made + (quint64)since.elapsed());
	QApplication::sendEvent(window, &up);
	QApplication::processEvents();
	return was;
}

#endif
