/*
 * gui/let_press.h -- a button that acts on the row chosen, off where none is: fuzznet sec 2450.
 *
 * A page filled again at a host's poll has no row for a moment, and has it back before anything is drawn.
 * The button somebody stood on with the keyboard went off in that moment, and Qt moved the keyboard on to
 * whatever came next: off Answer, as a call rang, and off Remove between its two presses. So the button the
 * keyboard is on goes off once the page is done, and not at all where the row is back by then.
 *
 * Header-only, as combo.h is.
 */
#ifndef FZN_GUI_LET_PRESS_H
#define FZN_GUI_LET_PRESS_H

#include <QTimer>
#include <QVariant>
#include <QWidget>

static inline void fzn_let_press(QWidget *button, bool on)
{
	constexpr char going_off[] = "fzn_going_off";

	if (on || button->window()->focusWidget() != button) {
		button->setProperty(going_off, QVariant());
		button->setEnabled(on);
		return;
	}
	if (button->property(going_off).toBool() || !button->isEnabled())
		return;
	button->setProperty(going_off, true);
	QTimer::singleShot(0, button, [button]() {
		if (button->property("fzn_going_off").toBool())
			button->setEnabled(false);
		button->setProperty("fzn_going_off", QVariant());
	});
}

#endif /* FZN_GUI_LET_PRESS_H */
