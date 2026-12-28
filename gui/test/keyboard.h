/*
 * gui/test/keyboard.h -- which field a phone's keyboard was brought up for, sec 2202: gui/type_here.h
 * asks it here instead of Android, for as long as one of these stands.
 */
#ifndef FZN_GUI_TEST_KEYBOARD_H
#define FZN_GUI_TEST_KEYBOARD_H

#include "../type_here.h"

class fzn_test_keyboard {
public:
	fzn_test_keyboard() : m_was(fzn_keyboard_hook())
	{
		field() = nullptr;
		fzn_keyboard_hook() = [](QWidget *w) { field() = w; };
	}
	~fzn_test_keyboard() { fzn_keyboard_hook() = m_was; }
	fzn_test_keyboard(const fzn_test_keyboard &) = delete;
	fzn_test_keyboard &operator=(const fzn_test_keyboard &) = delete;

	/* The last one it was brought up for; null for none. */
	static QWidget *&field()
	{
		static QWidget *last = nullptr;
		return last;
	}

private:
	fzn_keyboard_fn m_was;
};

#endif
