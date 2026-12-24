/*
 * font_scale.h -- a view measured as a phone shows it with its font made
 * larger: Android's font scale 1.5 on a 412 px screen (fuzzypickles' walk,
 * 2026-12-24, found five pages scrolling sideways there). Header-only, for
 * the views' tests.
 */
#ifndef FZN_GUI_TEST_FONT_SCALE_H
#define FZN_GUI_TEST_FONT_SCALE_H

#include <QApplication>
#include <QFont>
#include <QLayout>
#include <QStringList>
#include <QWidget>

/* The view's least width with every font `scale` times as large; into
 * `wide`, where given, each widget that alone needs more than `limit`,
 * named for the failure's message. The view's own font is put back. */
static inline int fzn_test_width_at_scale(QWidget *view, double scale, int limit, QStringList *wide)
{
	const QFont was = view->font();
	QFont big = was;
	int width;

	if (big.pointSizeF() > 0)
		big.setPointSizeF(big.pointSizeF() * scale);
	else
		big.setPixelSize((int)(big.pixelSize() * scale));
	view->setFont(big);
	QApplication::processEvents();
	for (QWidget *w : view->findChildren<QWidget *>())
		if (w->layout())
			w->layout()->invalidate();
	if (view->layout())
		view->layout()->invalidate();
	width = view->minimumSizeHint().width();
	if (wide)
		for (QWidget *w : view->findChildren<QWidget *>())
			if (!w->isHidden() && w->minimumSizeHint().width() > limit)
				*wide << QStringLiteral("%1 %2 (%3)")
				                 .arg(QString::fromLatin1(w->metaObject()->className()), w->objectName(),
				                      QString::number(w->minimumSizeHint().width()));
	view->setFont(was);
	QApplication::processEvents();
	return width;
}

#endif
