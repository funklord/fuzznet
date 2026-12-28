/*
 * gui/type_here.h -- a field somebody is put in to type, sec 2202: the focus, and a phone's keyboard,
 * which Android brings up for a finger on a field and not for setFocus(). A person who pressed New
 * folder had the cursor in its name and nothing to type with (fuzzypickles, 20261228T2050Z).
 *
 * For what the person's own press brought up, a name asked for or a line answered. A view that
 * opens, is read again or is laid out anew takes the focus alone: a keyboard then covers half the
 * phone unasked. `make style` refuses a bare setFocus() on a field in gui/ but where the line says
 * `keyboard-not:` and why.
 *
 * Header-only, with no Q_OBJECT and therefore no moc.
 */
#ifndef FZN_GUI_TYPE_HERE_H
#define FZN_GUI_TYPE_HERE_H

#include <qtkit/qtkit_field.h>

#include <QWidget>

/* WHAT BRINGS THE KEYBOARD: qtkit's, which does so on Android alone; a test puts its own here. */
typedef void (*fzn_keyboard_fn)(QWidget *field);

inline fzn_keyboard_fn &fzn_keyboard_hook()
{
	static fzn_keyboard_fn bring = qtkit_bring_keyboard;
	return bring;
}

inline void fzn_type_here(QWidget *field, Qt::FocusReason reason = Qt::OtherFocusReason)
{
	field->setFocus(reason);
	fzn_keyboard_hook()(field);
}

#endif
