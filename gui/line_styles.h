/*
 * gui/line_styles.h -- *bold*, _italic_, ~struck out~ and `as typed` in a line, sec 2273.
 *
 * THE MARKS STAY WHERE THEY WERE WRITTEN, as Thunderbird and the mail and news programs
 * before it show them: what somebody wrote is never changed on the way to the eye, so a
 * line that meant its stars -- 2*3*4, a file's pattern -- loses nothing by being read as
 * emphasis, and what is copied, quoted or shown where there are no styles is the same text.
 *
 * WHAT IS EMPHASIS: a mark at the start or after a space, an opening bracket, a quote, a
 * dash or another mark, with no space after it; and the same mark after something not a
 * space, before the end, a space or what ends a sentence, on the same line. So a name_with_
 * underscores and an address are left alone. Between backticks nothing else is read; three
 * of them open a block that may run over several lines.
 *
 * Header-only, with no Q_OBJECT.
 */
#ifndef FZN_GUI_LINE_STYLES_H
#define FZN_GUI_LINE_STYLES_H

#include <QFont>
#include <QFontDatabase>
#include <QString>
#include <QTextCharFormat>
#include <QTextCursor>
#include <QTextLayout>
#include <QVector>

#include <functional>

inline bool fzn_style_opens(const QString &t, int i)
{
	return i + 1 < t.size() && !t.at(i + 1).isSpace()
	       && (!i || t.at(i - 1).isSpace() || QStringLiteral("([{\"'-*_~").contains(t.at(i - 1)));
}

inline bool fzn_style_closes(const QString &t, int i)
{
	return i > 0 && !t.at(i - 1).isSpace()
	       && (i + 1 == t.size() || t.at(i + 1).isSpace() || QStringLiteral(".,;:!?)]}\"'-*_~").contains(t.at(i + 1)));
}

/* EACH EMPHASIS IN `text`, its marks with it, from its `from`th character on. They may
 * lie within one another: each says only what is its own. */
inline QVector<QTextLayout::FormatRange> fzn_line_styles(const QString &text, int from = 0)
{
	QVector<QTextLayout::FormatRange> out;
	/* MOST LINES HAVE NONE, and a list asks every row at each line that comes. */
	if (!text.contains(QLatin1Char('*')) && !text.contains(QLatin1Char('_')) && !text.contains(QLatin1Char('~'))
	    && !text.contains(QLatin1Char('`')))
		return out;
	QVector<bool> typed(text.size(), false);
	const auto add = [&out](int start, int end, const QTextCharFormat &format) {
		QTextLayout::FormatRange r;

		r.start = start;
		r.length = end - start;
		r.format = format;
		out << r;
	};
	const QChar tick = QLatin1Char('`');

	for (int i = text.indexOf(tick, from); i >= 0; i = text.indexOf(tick, i)) {
		const bool block = text.mid(i, 3) == QLatin1String("```");
		const int mark = block ? 3 : 1;
		const int end = text.indexOf(block ? QStringLiteral("```") : QString(tick), i + mark);
		const int line = block ? -1 : text.indexOf(QLatin1Char('\n'), i);

		if (end < 0 || end == i + mark || (line >= 0 && line < end) || (!block && !fzn_style_opens(text, i))) {
			i += mark;
			continue;
		}
		QTextCharFormat as_typed;
		as_typed.setFontFamilies(QFontDatabase::systemFont(QFontDatabase::FixedFont).families());
		as_typed.setFontFixedPitch(true);
		add(i, end + mark, as_typed);
		for (int k = i; k < end + mark; k++)
			typed[k] = true;
		i = end + mark;
	}
	for (const char mark : { '*', '_', '~' }) {
		const QChar m = QLatin1Char(mark);

		for (int i = from; i < text.size(); i++) {
			/* DOUBLED IT IS SOMETHING ELSE: __init__, a power, a rule of stars. */
			if (text.at(i) != m || typed[i] || !fzn_style_opens(text, i) || text.at(i + 1) == m || (i && text.at(i - 1) == m))
				continue;
			int end = i + 2;
			while (end < text.size() && text.at(end) != QLatin1Char('\n')
			       && (text.at(end) != m || typed[end] || !fzn_style_closes(text, end)))
				end++;
			if (end >= text.size() || text.at(end) != m)
				continue;
			QTextCharFormat f;
			if (mark == '*')
				f.setFontWeight(QFont::Bold);
			else if (mark == '_')
				f.setFontItalic(true);
			else
				f.setFontStrikeOut(true);
			add(i, end + 1, f);
			i = end;
		}
	}
	return out;
}

/* WHAT IS CHOSEN PUT BETWEEN MARKS, or taken out from between them where it stands so; with
 * nothing chosen, the marks alone and the cursor between them. Each line of several has its
 * own, as an emphasis ends with its line; backticks take them as one block. */
inline void fzn_style_put(QTextCursor at, QChar mark, const std::function<void(const QTextCursor &)> &stand)
{
	QString words = at.selectedText();
	const bool block = mark == QLatin1Char('`') && words.contains(QChar::ParagraphSeparator);
	const QString m = block ? QStringLiteral("```") : QString(mark);
	const int start = at.selectionStart();

	words.replace(QChar::ParagraphSeparator, QLatin1Char('\n'));
	QStringList lines = block ? QStringList(words) : words.split(QLatin1Char('\n'));
	bool off = !words.isEmpty();
	for (const QString &line : lines) {
		const QString in = line.trimmed();

		off = off && (in.isEmpty() || (in.size() > 2 * m.size() && in.startsWith(m) && in.endsWith(m)));
	}
	for (QString &line : lines) {
		const QString in = line.trimmed();

		if (in.isEmpty() && !words.isEmpty())
			continue;
		const int before = line.indexOf(in);
		line = line.left(before) + (off ? in.mid(m.size(), in.size() - 2 * m.size()) : m + in + m)
		       + line.mid(before + in.size());
	}
	const QString now = lines.join(QLatin1Char('\n'));
	at.insertText(now);
	at.setPosition(words.isEmpty() ? start + m.size() : start);
	if (!words.isEmpty())
		at.setPosition(start + now.size(), QTextCursor::KeepAnchor);
	stand(at);
}

#endif /* FZN_GUI_LINE_STYLES_H */
