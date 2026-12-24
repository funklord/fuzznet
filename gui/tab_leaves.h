/*
 * gui/tab_leaves.h -- Tab moves on to what comes next, from a table and from a
 * box to write in, so that a person on the keyboard reaches every control of a
 * view (fuzzypickles' walk with keys and a screen reader, 2026-12-24).
 *
 * A QTableWidget keeps Qt's `tabKeyNavigation` on: with rows in it Tab went
 * round its cells for ever, and Hosts, Nearby and the leg table held what came
 * after them out of reach forwards. A QPlainTextEdit types the tab, so a
 * note's Save, New note and the rest could not be reached from its text. The
 * arrows still move between cells, and a tab is still pasted where one is
 * wanted.
 *
 * Header-only, with no Q_OBJECT.
 */
#ifndef FZN_GUI_TAB_LEAVES_H
#define FZN_GUI_TAB_LEAVES_H

#include <QAbstractItemView>
#include <QPlainTextEdit>

inline void fzn_tab_leaves(QAbstractItemView *view)
{
	view->setTabKeyNavigation(false);
}

inline void fzn_tab_leaves(QPlainTextEdit *edit)
{
	edit->setTabChangesFocus(true);
}

#endif /* FZN_GUI_TAB_LEAVES_H */
