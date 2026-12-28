/*
 * gui/ring_words.h -- how a device asked to ring stands, in a person's words (sec 2183): one way
 * for every view that asks one, the estate's list, the hosts' and the map (sec 2190).
 *
 * Header-only, with no Q_OBJECT.
 */
#ifndef FZN_GUI_RING_WORDS_H
#define FZN_GUI_RING_WORDS_H

#include "../local/rpc.h"

#include <QDateTime>
#include <QLocale>
#include <QObject>
#include <QString>

/* WHAT CAME OF ASKING IT TO RING, in a person's words (sec 2183): the truth of it, and where it
 * was last where that is held, since one that cannot be heard may still be looked for there. */
inline QString fzn_ring_words(const fzn_rpc_ring_t &r)
{
	QString said;

	switch (r.state) {
	case FZN_RPC_RING_ASKING:
		said = QObject::tr("Not reached yet. It is asked again for some minutes.");
		break;
	case FZN_RPC_RING_TOLD:
		said = QObject::tr("Reached. Waiting for it to ring.");
		break;
	case FZN_RPC_RING_SHOWN:
		said = QObject::tr("Its screen shows that you look for it. It makes no sound.");
		break;
	case FZN_RPC_RING_RINGS:
		/* NO SECONDS: the line is spoken as it changes, and would be every one of them. */
		said = QObject::tr("It rings.");
		break;
	case FZN_RPC_RING_SILENT:
		said = QObject::tr("Reached, but nothing there can sound.");
		break;
	case FZN_RPC_RING_ENDED:
		said = QObject::tr("Somebody ended it at the device.");
		/* ROUGHLY, for the reason above: until when it is refused there (sec 2194). */
		if (r.left_s > 3600u)
			said = QObject::tr("Somebody ended it at the device. It rings for this one again within a day.");
		else if (r.left_s > 600u)
			said = QObject::tr("Somebody ended it at the device. It rings for this one again within an hour.");
		else if (r.left_s)
			said = QObject::tr("Somebody ended it at the device. It rings for this one again in some minutes.");
		break;
	case FZN_RPC_RING_OVER:
		said = QObject::tr("It rang for two minutes, and nobody ended it there.");
		break;
	case FZN_RPC_RING_STOPPED:
		said = QObject::tr("It rings no more.");
		break;
	case FZN_RPC_RING_BUSY:
		said = QObject::tr("It was asked too often, and rings for nobody for a while.");
		break;
	case FZN_RPC_RING_DENIED:
		said = QObject::tr("It does not let this device make it ring.");
		break;
	case FZN_RPC_RING_OLDER:
		said = QObject::tr("Its program is too old to be made to ring. Update it first.");
		break;
	case FZN_RPC_RING_UNREACHED:
		said = QObject::tr("It was not reached, and is asked no more. It may be off, or without a network.");
		break;
	default:
		said = QObject::tr("This program is older than the answer it got.");
		break;
	}
	if (r.placed)
		said = QObject::tr("%1 It was last at %2, %3 on %4.")
		               .arg(said)
		               .arg(r.lat_e7 / 1e7, 0, 'f', 5)
		               .arg(r.lon_e7 / 1e7, 0, 'f', 5)
		               .arg(QLocale().toString(QDateTime::fromSecsSinceEpoch((qint64)r.at_s), QLocale::ShortFormat));
	else if (r.lost)
		said = QObject::tr("%1 Where it was last is not known here.").arg(said);
	return said;
}

#endif
