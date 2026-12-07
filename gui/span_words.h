/* A SPAN in a person's words -- a week, 3 days, 12 h -- where the
 * location view said what it keeps and the reach view what a relay counts
 * over (sec 1727). Header-only, as size_words.h, so a view takes it without
 * a link rule. */

#ifndef FZN_GUI_SPAN_WORDS_H
#define FZN_GUI_SPAN_WORDS_H

#include <QObject>
#include <QString>

#include <stdint.h>

static inline QString fzn_span_words(uint32_t s)
{
	if (s % (7u * 86400u) == 0)
		return s == 7u * 86400u ? QObject::tr("a week") : QObject::tr("%1 weeks").arg(s / (7u * 86400u));
	if (s % 86400u == 0)
		return s == 86400u ? QObject::tr("a day") : QObject::tr("%1 days").arg(s / 86400u);
	if (s % 3600u == 0)
		return QObject::tr("%1 h").arg(s / 3600u);
	if (s % 60u == 0)
		return QObject::tr("%1 min").arg(s / 60u);
	return QObject::tr("%1 s").arg(s);
}

#endif
