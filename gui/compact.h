/*
 * AS COMPACT AS THE DESKTOP'S OWN PROGRAMS, sec 1876, the holder's of 2026-12-17: "all the
 * widgets are much taller than they'd normally be, wasting space and decreasing readability".
 *
 * A FINGER'S SIZES ARE A FINGER'S, `fzn_finger()`: on Android, and where a touch screen is
 * there, and not where a window is merely narrow, which is a layout and may be a mouse's.
 *
 * A TABLE'S ROWS are as tall as their text wants and not Qt's 30 px, `fzn_compact_rows`.
 *
 * The margins round a page and between what is on it are the program's to set, through its
 * style, as they are its other windows' too; a view that holds others sets none of its own.
 * (A label with nothing to say takes no height: `plain_label.h`.)
 *
 * The rows are qtview's app/compact.cpp, which qtkit is to have; this goes when it does.
 * Header-only, so a host needs nothing compiled for it.
 */
#ifndef FZN_GUI_COMPACT_H
#define FZN_GUI_COMPACT_H

#include <QHeaderView>
#include <QInputDevice>
#include <QLayout>
#include <QTableView>

inline int &fzn_finger_pinned()
{
	static int pinned = -1;
	return pinned;
}

/* A HOST THAT KNOWS says so, 1 or 0, and a test does; -1 to go by the devices again. Read
 * as a view is made or laid out. */
inline void fzn_finger_pin(int finger) { fzn_finger_pinned() = finger < 0 ? -1 : finger ? 1 : 0; }

/* WHETHER A FINGER may be what points here. */
inline bool fzn_finger()
{
	if (fzn_finger_pinned() >= 0)
		return fzn_finger_pinned() == 1;
#ifdef Q_OS_ANDROID
	return true;
#else
	for (const QInputDevice *d : QInputDevice::devices())
		if (d->type() == QInputDevice::DeviceType::TouchScreen)
			return true;
	return false;
#endif
}

/* ROWS AS TALL AS THEIR TEXT, for a mouse; a finger keeps the taller. */
inline void fzn_compact_rows(QTableView *table)
{
	QHeaderView *const rows = table->verticalHeader();

	if (!fzn_finger())
		rows->setDefaultSectionSize(rows->minimumSectionSize());
}

/* A BOX THAT ONLY HOLDS OTHERS on a page that has its margin already. */
inline void fzn_no_margins(QLayout *box)
{
	box->setContentsMargins(0, 0, 0, 0); /* qtty-allow: none at all, in pixels or cells */
}

#endif /* FZN_GUI_COMPACT_H */
