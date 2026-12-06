/*
 * A VIEW AS A PERSON SEES IT, for the passes sec 1705 asks for: with
 * FZN_SHOT_DIR set, a view test saves its widget, holding the data its
 * scripted node gave it, as DIR/NAME-320.png at a cover screen's width and
 * DIR/NAME-wide.png at a desktop's, to be looked at. Unset, nothing is done,
 * so a test run is unchanged. The view is shown for the grab and hidden
 * again, and laid out at each width as a resize lays it out, its phone
 * layout included.
 */
#ifndef FZN_GUI_TEST_SHOT_H
#define FZN_GUI_TEST_SHOT_H

#include <QCoreApplication>
#include <QPixmap>
#include <QString>
#include <QWidget>

#include <stdlib.h>

static inline void fzn_test_shot(QWidget *view, const char *name)
{
	const char *dir = getenv("FZN_SHOT_DIR");

	if (!dir || !*dir || !view)
		return;
	const QSize was = view->size();
	const bool shown = view->isVisible();
	/* THE HEIGHT IT NEEDS AT 320 PX, where its rows wrap: a layout that
	 * says one, else its size hint, and a phone's screen at the least. */
	const int needed = view->hasHeightForWidth() ? view->heightForWidth(320) : view->sizeHint().height();
	const int height = needed > 480 ? needed : 480;

	view->resize(320, height);
	view->show();
	QCoreApplication::processEvents();
	(void)view->grab().save(QString::fromUtf8(dir) + QLatin1Char('/') + QString::fromUtf8(name) + "-320.png");
	/* AND AS TALL AS IT NEEDS AT A DESKTOP'S WIDTH: capped, a view with
	 * its expanders open squeezed its list to its least and read as a
	 * fault in the location view. */
	const int wide_needed = view->hasHeightForWidth() ? view->heightForWidth(900) : view->sizeHint().height();
	view->resize(900, wide_needed > 480 ? wide_needed : 480);
	QCoreApplication::processEvents();
	(void)view->grab().save(QString::fromUtf8(dir) + QLatin1Char('/') + QString::fromUtf8(name) + "-wide.png");
	view->resize(was);
	if (!shown)
		view->hide();
	QCoreApplication::processEvents();
}

#endif /* FZN_GUI_TEST_SHOT_H */
