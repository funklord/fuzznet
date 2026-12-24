/*
 * find_keys.h -- a finder's keys pressed as a person presses them, sec 1975:
 * the search field a view's list is found by, known by its placeholder, and
 * Down or Return sent to it, through every filter on the way.
 *
 * HEADER-ONLY, as shot.h is: a test includes it and no link line names it.
 */
#ifndef FZN_GUI_TEST_FIND_KEYS_H
#define FZN_GUI_TEST_FIND_KEYS_H

#include <QApplication>
#include <QKeyEvent>
#include <QLineEdit>
#include <QString>
#include <QWidget>

static inline QLineEdit *fzn_test_finder(QWidget *view, const QString &placeholder)
{
	for (QLineEdit *field : view->findChildren<QLineEdit *>())
		if (field->placeholderText() == placeholder)
			return field;
	return nullptr;
}

/* `key` pressed and let go in `to`, shown first: a list not on the screen
 * has no row a finder can go to. */
static inline void fzn_test_press(QWidget *to, int key)
{
	QKeyEvent press(QEvent::KeyPress, key, Qt::NoModifier);
	QKeyEvent lift(QEvent::KeyRelease, key, Qt::NoModifier);

	if (!to)
		return;
	to->window()->show();
	QApplication::processEvents();
	QApplication::sendEvent(to, &press);
	QApplication::sendEvent(to, &lift);
	QApplication::processEvents();
}

#endif /* FZN_GUI_TEST_FIND_KEYS_H */
