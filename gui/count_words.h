/* A COUNT AS A PERSON READS IT, sec 1807: "1 file", "3 files", where the
 * views wrote "3 file(s)" -- and Qt's "%n" with no translator loaded writes
 * "(s)" as it stands. Header-only, as size_words.h is. The plural is passed,
 * since English has more than one way to make it ("copies", "people"). */

#ifndef FZN_GUI_COUNT_WORDS_H
#define FZN_GUI_COUNT_WORDS_H

#include <QLatin1String>
#include <QObject>
#include <QString>
#include <QStringList>

static inline QString fzn_count_words(long long n, const char *one, const char *many)
{
	return QStringLiteral("%1 %2").arg(n).arg(QLatin1String(n == 1 ? one : many));
}

/* NAMES IN A SENTENCE, sec 2355: the first `most` of them and how many more, as
 * three hundred hosts' names filled a phone's screen many times over. */
static inline QString fzn_first_names(const QStringList &names, int most, const QString &between = QStringLiteral(", "))
{
	if (names.size() <= most + 1)
		return names.join(between);
	return QObject::tr("%1 and %2 more").arg(names.mid(0, most).join(between)).arg(names.size() - most);
}

#endif
