/*
 * gui/allow_way.h -- the way on from a refusal the platform made: the
 * microphone, the camera, the position, not allowed for this program.
 *
 * A view said "allow it in the system's settings" and left the person to
 * find them (fuzzypickles' Android walk, item 12). A view cannot open a
 * phone's settings for its program; the host can -- an Android app opens
 * its own page there -- so the host gives a way once, `fzn_on_allow`, and a
 * view that meets a refusal offers it beside the words. A host that gives
 * none leaves the words alone.
 *
 * Header-only, so a host needs nothing compiled for it; the one way is
 * kept in an inline function's static, shared by every view.
 */
#ifndef FZN_GUI_ALLOW_WAY_H
#define FZN_GUI_ALLOW_WAY_H

#include <QObject>
#include <QString>

#include <functional>
#include <utility>

/* WHAT WAS REFUSED, for the host to open the right page. */
enum fzn_allow_what { FZN_ALLOW_MICROPHONE = 1, FZN_ALLOW_CAMERA = 2, FZN_ALLOW_LOCATION = 3 };

inline std::function<bool(int what)> &fzn_allow_opener()
{
	static std::function<bool(int what)> open;
	return open;
}

/* THE HOST'S WAY to where `what` is allowed: whether it opened it. Empty,
 * the default, offers nothing. */
inline void fzn_on_allow(std::function<bool(int what)> open) { fzn_allow_opener() = std::move(open); }

inline bool fzn_can_allow() { return static_cast<bool>(fzn_allow_opener()); }

/* Opened, where the host gave a way and it opened one. */
inline bool fzn_allow(int what) { return fzn_can_allow() && fzn_allow_opener()(what); }

/* The words on the button that offers it. */
inline QString fzn_allow_words() { return QObject::tr("Allow it"); }

#endif /* FZN_GUI_ALLOW_WAY_H */
