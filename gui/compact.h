/*
 * AS COMPACT AS THE DESKTOP'S OWN PROGRAMS, sec 1876, the holder's of 2026-12-17: "all the
 * widgets are much taller than they'd normally be, wasting space and decreasing readability".
 *
 * Rows as tall as their text under a mouse, a finger's sizes and whether there is a finger
 * are qtkit_style's, which a host's windows are drawn with (sec 2187).
 *
 * The margins round a page and between what is on it are the program's to set, through its
 * style, as they are its other windows' too; a view that holds others sets none of its own.
 * (A label with nothing to say takes no height: `plain_label.h`.)
 *
 * Header-only, so a host needs nothing compiled for it.
 */
#ifndef FZN_GUI_COMPACT_H
#define FZN_GUI_COMPACT_H

#include <QLayout>

/* A BOX THAT ONLY HOLDS OTHERS on a page that has its margin already. */
inline void fzn_no_margins(QLayout *box)
{
	box->setContentsMargins(0, 0, 0, 0); /* qtty-allow: none at all, in pixels or cells */
}

#endif /* FZN_GUI_COMPACT_H */
