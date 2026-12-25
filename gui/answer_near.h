/*
 * AN ACT's ANSWER NEAR THE ACT, sec 1731: a view that says what an act came
 * to on one line at its foot said it past every table between -- off a
 * phone's screen when the act was at the top (the hosts view's Rename, the
 * contacts view's Approve). `fzn_answer_near(view, line)` moves the line,
 * as each button of the view is clicked or chooser chosen from, or Return
 * is pressed in one of its text boxes -- Rename's name typed -- to just
 * under the row of the view's own column that holds it; nothing else
 * changes, so a view whose acts sit above its foot keeps its line there
 * until one is acted on.
 *
 * AT THE CLICK, NOT THE PRESS: moved at a button's press, the line took its
 * height out from above the button before the release, which then fell on
 * nothing -- Ask on the contacts view rose 19 px under the finger and was
 * never clicked (fuzzypickles, 20261224T0251Z).
 *
 * The column is the view's own layout, a QBoxLayout; a line not directly in
 * it, or an act in no row of it, leaves the line where it is. Buttons and
 * choosers made after the call are not followed.
 *
 * Header-only, with no Q_OBJECT, so a host needs no moc for it.
 */
#ifndef FZN_GUI_ANSWER_NEAR_H
#define FZN_GUI_ANSWER_NEAR_H

#include <qtkit/qtkit_announce.h>

#include <QAbstractButton>
#include <QBoxLayout>
#include <QComboBox>
#include <QLabel>
#include <QLayout>
#include <QLayoutItem>
#include <QLineEdit>
#include <QWidget>

/* Whether `item` of the column holds `w`: the widget itself, a widget it is
 * inside, or a nested layout holding either. */
static inline bool fzn_answer_row_holds(QLayoutItem *item, QWidget *w)
{
	if (!item)
		return false;
	if (QWidget *iw = item->widget())
		return iw == w || iw->isAncestorOf(w);
	if (QLayout *l = item->layout()) {
		for (int i = 0; i < l->count(); i++)
			if (fzn_answer_row_holds(l->itemAt(i), w))
				return true;
	}
	return false;
}

/* The line moved under the row holding `act`; where already there, or
 * where either cannot be found, nothing moves. */
static inline void fzn_answer_move(QWidget *view, QWidget *line, QWidget *act)
{
	auto *col = qobject_cast<QBoxLayout *>(view->layout());
	int at = -1, now;

	if (!col || (now = col->indexOf(line)) < 0)
		return;
	for (int i = 0; i < col->count(); i++)
		if (i != now && fzn_answer_row_holds(col->itemAt(i), act)) {
			at = i;
			break;
		}
	if (at < 0)
		return;
	/* ITS PLACE once the line is out: one less where it stood above. */
	const int want = at < now ? at + 1 : at;
	if (want == now)
		return;
	col->removeWidget(line);
	col->insertWidget(want, line);
}

static inline void fzn_answer_near(QWidget *view, QWidget *line)
{
	if (!view || !line)
		return;
	/* AND SAID TO A SCREEN READER as it changes (qtkit_announce_changes): the
	 * answer to an act, and a failure, were silent to one. */
	if (auto *label = qobject_cast<QLabel *>(line))
		qtkit_announce_changes(label);
	for (QAbstractButton *b : view->findChildren<QAbstractButton *>())
		QObject::connect(b, &QAbstractButton::clicked, line, [view, line, b]() { fzn_answer_move(view, line, b); });
	for (QComboBox *c : view->findChildren<QComboBox *>())
		QObject::connect(c, QOverload<int>::of(&QComboBox::activated), line,
		                 [view, line, c](int) { fzn_answer_move(view, line, c); });
	for (QLineEdit *e : view->findChildren<QLineEdit *>())
		QObject::connect(e, &QLineEdit::returnPressed, line, [view, line, e]() { fzn_answer_move(view, line, e); });
}

#endif /* FZN_GUI_ANSWER_NEAR_H */
