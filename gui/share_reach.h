/*
 * A LOCATION SHARE THAT HELD ON THIS DEVICE ALONE, sec 2028: a share is the
 * user's, an estate setting carried to every device, and a device that may
 * not write the estate's settings changes only its own (`ok host`,
 * `reaches_siblings` 0). The views said "no longer sees your position" of a
 * share the other devices went on serving. One sentence for the three views
 * that share, so they say the same and a translator meets it once.
 */
#ifndef FZN_GUI_SHARE_REACH_H
#define FZN_GUI_SHARE_REACH_H

#include "own_way.h"
#include <QObject>
#include <QString>

/* What is true of `name`'s share after it was turned `on` or off on this
 * device only. */
inline QString fzn_share_here_only_words(const QString &name, bool on)
{
	return on ? QObject::tr("%1 sees your position from this device only: this device may not change "
	                        "what all yours share, so the others keep what they had. To share it from "
	                        "all of them, share it on one of your devices in charge.")
	                    .arg(fzn_own_way(name))
	          : QObject::tr("Stopped on this device only: %1 still sees your position from your other "
	                        "devices, as this one may not change what all yours share. Stop it on one "
	                        "of your devices in charge, or on each of the others.")
	                    .arg(fzn_own_way(name));
}

#endif /* FZN_GUI_SHARE_REACH_H */
