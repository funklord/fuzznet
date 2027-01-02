/*
 * gui/tab_as_read.h -- Tab goes through a view as it is read: fuzznet sec 2450.
 *
 * Qt goes through a window's parts in the order they were MADE, which in most views here was not the
 * order they stand in: from Send up to what finds a line, from a list to the field over it, past a
 * row and back. Who has a keyboard and no pointer lost the place at each, and a screen reader's own
 * keys go the same way. `fzn_tab_as_read(view)`, once all of it stands in its layouts, has Tab follow
 * the layouts, into the pages and the boxes in them.
 *
 * Header-only, as combo.h is.
 */
#ifndef FZN_GUI_TAB_AS_READ_H
#define FZN_GUI_TAB_AS_READ_H

#include <QLayout>
#include <QList>
#include <QScrollArea>
#include <QSplitter>
#include <QTabBar>
#include <QTabWidget>
#include <QWidget>

static inline void fzn_tab_gather(QWidget *w, QList<QWidget *> &out);

static inline void fzn_tab_gather(QLayout *l, QList<QWidget *> &out)
{
	for (int i = 0; l && i < l->count(); i++) {
		QLayoutItem *const item = l->itemAt(i);

		if (item->widget())
			fzn_tab_gather(item->widget(), out);
		else
			fzn_tab_gather(item->layout(), out);
	}
}

static inline void fzn_tab_gather(QWidget *w, QList<QWidget *> &out)
{
	if (auto *tabs = qobject_cast<QTabWidget *>(w)) {
		out << tabs->tabBar();
		for (int i = 0; i < tabs->count(); i++)
			fzn_tab_gather(tabs->widget(i), out);
		return;
	}
	if (auto *parts = qobject_cast<QSplitter *>(w)) {
		for (int i = 0; i < parts->count(); i++)
			fzn_tab_gather(parts->widget(i), out);
		return;
	}
	if ((w->focusPolicy() & Qt::TabFocus) && !w->focusProxy())
		out << w;
	if (auto *area = qobject_cast<QScrollArea *>(w)) {
		if (area->widget())
			fzn_tab_gather(area->widget(), out);
		return;
	}
	fzn_tab_gather(w->layout(), out);
}

static inline void fzn_tab_as_read(QWidget *view)
{
	QList<QWidget *> parts;

	fzn_tab_gather(view->layout(), parts);
	/* FROM THE LAST, each to just after the first: gone through from the first, each after the one
	 * before it, Qt 6.8 left the last of some where it had been. */
	for (int i = (int)parts.size() - 1; i > 0; i--)
		QWidget::setTabOrder(parts.first(), parts[i]);
}

#endif /* FZN_GUI_TAB_AS_READ_H */
