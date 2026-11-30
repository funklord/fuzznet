/*
 * Whether a view lays itself out for a phone: fuzznet sec 1271, from
 * fuzzypickles' 20261118T1445Z -- three views each switched at 400 px, under
 * a Pixel's 411 dp, so the phone layout reached only the smallest phones.
 *
 * BELOW 600 IS A PHONE, as Android has drawn the line since 3.2's sw600dp
 * qualifier (2011) and still does as the compact window class. Widths are
 * Qt's logical pixels, which are a phone's dp.
 *
 * A HOST THAT KNOWS ITS LAYOUT says so: fzn_phone_layout_pin(1) or (0) for
 * every view in the process, -1 to follow the width again -- the choice not
 * to choose, the default. A view reads it at its resize, and a pin that
 * changes the answer reaches the views already drawn at once (sec 1580):
 * each view that reads it is sent a resize to its own size, since a person
 * choosing Desktop in a window that keeps its size, or a view on a hidden
 * tab, gets no resize of its own -- fuzzypickles' 20261130T1756Z, the
 * traffic view left folded.
 *
 * ONLY THOSE VIEWS, AND ONLY WHILE THEY LIVE: each says so with
 * fzn_phone_layout_watch(this) when it is made. The first answer sent the
 * resize to every widget in the application, from one list taken first; a
 * resize handler that deleted a widget left the rest of that list dangling,
 * and fuzzypickles' window crashed in notifyInternal2 on its pin
 * (20261130T1913Z). Held as QPointers, a view gone is passed over.
 *
 * Header-only, so a host needs nothing compiled for it.
 */
#ifndef FZN_GUI_PHONE_LAYOUT_H
#define FZN_GUI_PHONE_LAYOUT_H

#include <QApplication>
#include <QList>
#include <QPointer>
#include <QResizeEvent>
#include <QWidget>

#define FZN_PHONE_LAYOUT_WIDTH_PX 600

inline int &fzn_phone_layout_pinned()
{
	static int pinned = -1;
	return pinned;
}

/* The views that read the layout, each as long as it lives. */
inline QList<QPointer<QWidget>> &fzn_phone_layout_watched()
{
	static QList<QPointer<QWidget>> views;
	return views;
}

inline void fzn_phone_layout_watch(QWidget *view)
{
	QList<QPointer<QWidget>> &views = fzn_phone_layout_watched();

	views.removeAll(QPointer<QWidget>());
	views.append(view);
}

inline void fzn_phone_layout_pin(int phone)
{
	const int was = fzn_phone_layout_pinned();

	fzn_phone_layout_pinned() = phone < 0 ? -1 : phone ? 1 : 0;
	if (fzn_phone_layout_pinned() == was || !qApp)
		return;
	/* EACH VIEW TOLD, by the event it already reads the layout on; a copy
	 * walked, and a view deleted on the way passed over. */
	const QList<QPointer<QWidget>> views = fzn_phone_layout_watched();
	for (const QPointer<QWidget> &w : views) {
		if (!w)
			continue;
		QResizeEvent same(w->size(), w->size());
		QCoreApplication::sendEvent(w.data(), &same);
	}
}

/* Whether a view `width` logical pixels wide is laid out for a phone. */
inline bool fzn_phone_layout(int width)
{
	const int pinned = fzn_phone_layout_pinned();
	return pinned >= 0 ? pinned == 1 : width < FZN_PHONE_LAYOUT_WIDTH_PX;
}

#endif /* FZN_GUI_PHONE_LAYOUT_H */
