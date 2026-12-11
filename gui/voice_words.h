/*
 * WHAT A VOICE MESSAGE IS CALLED, sec 1768: `voice-12s.opus` as a file, and "a
 * voice message, 0:12" to a person. Its length is in its name, so a list says it
 * without the file; the name is the sender's, and only that is believed of it.
 */
#ifndef FZN_GUI_VOICE_WORDS_H
#define FZN_GUI_VOICE_WORDS_H

#include <QObject>
#include <QRegularExpression>
#include <QString>

static inline QString fzn_voice_name(int seconds) { return QStringLiteral("voice-%1s.opus").arg(seconds); }

/* The seconds such a name says, or -1 for a file that is not so named. */
static inline int fzn_voice_named(const QString &name)
{
	static const QRegularExpression IS(QStringLiteral("^voice-([0-9]{1,4})s\\.opus$"));
	const QRegularExpressionMatch m = IS.match(name);

	return m.hasMatch() ? m.captured(1).toInt() : -1;
}

static inline QString fzn_voice_clock(int seconds)
{
	return QStringLiteral("%1:%2").arg(seconds / 60).arg(seconds % 60, 2, 10, QLatin1Char('0'));
}

static inline QString fzn_voice_words(int seconds)
{
	return QObject::tr("a voice message, %1").arg(fzn_voice_clock(seconds));
}

#endif
