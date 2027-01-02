/*
 * gui/own_way.h -- words of somebody's that run the other way than the program does, sec 2370.
 *
 * TWO RULES, and every view has them from here. A paragraph somebody wrote runs as its own first
 * letter does, whichever way the program runs: a line of Hebrew ends at the left with its mark, in an
 * English program too (`fzn_way_of`, `fzn_paragraphs`). And a name, or anything else of a person's, put
 * among the program's words is set apart (`fzn_own_way`), or it takes the number, the colon and the
 * next name beside it into its own direction: "23:01 NOA: hello?" was read as the time, what she
 * said, and then her name.
 *
 * SET APART BY U+2068 AND U+2069, which draw nothing and say that what is between them has no part in
 * the order of what is around it. They are for showing only. What is sent, kept, asked for or compared
 * never holds them: a name that does is refused (sec 2071). So a view sets apart where it builds what
 * it shows and nowhere else, and only what needs it -- text that runs as the program does is returned
 * as it is.
 *
 * Header-only, with no Q_OBJECT.
 */
#ifndef FZN_GUI_OWN_WAY_H
#define FZN_GUI_OWN_WAY_H

#include <QAbstractItemView>
#include <QFont>
#include <QGuiApplication>
#include <QPainter>
#include <QSizeF>
#include <QString>
#include <QStringList>
#include <QStyledItemDelegate>
#include <QTextLayout>
#include <QTextOption>
#include <QVariant>
#include <QVector>

#include <memory>
#include <utility>
#include <vector>

#define FZN_APART_FROM QChar(0x2068)
#define FZN_APART_TO QChar(0x2069)

/* WHICH WAY `text` RUNS: as its first letter, passing over what is set apart; the program's own where
 * it has none. */
inline Qt::LayoutDirection fzn_way_of(const QString &text)
{
	int apart = 0;

	for (const uint c : text.toUcs4()) {
		const QChar::Direction d = QChar::direction(c);

		if (d == QChar::DirLRI || d == QChar::DirRLI || d == QChar::DirFSI)
			apart++;
		else if (d == QChar::DirPDI)
			apart -= apart > 0;
		else if (!apart && d == QChar::DirL)
			return Qt::LeftToRight;
		else if (!apart && (d == QChar::DirR || d == QChar::DirAL))
			return Qt::RightToLeft;
	}
	return QGuiApplication::layoutDirection();
}

/* WITHOUT WHAT TURNS THE WORDS AFTER IT: an override or an embedding somebody typed, and an isolate
 * ended or begun alone, a space of no width in place of each, so that no place in the text moves. In
 * a line of theirs they turned the program's own words beside it, "(delivered)" and the time, or made
 * "exe.pdf" of "fdp.exe". Isolates in pairs stay, and the marks an Arabic or Hebrew keyboard has. */
inline QString fzn_turned_by_nothing(QString text)
{
	static const QChar nothing(0x200b);
	QVector<int> open;

	for (int i = 0; i < text.size(); i++) {
		const QChar::Direction d = text.at(i).direction();

		if (d == QChar::DirLRE || d == QChar::DirRLE || d == QChar::DirLRO || d == QChar::DirRLO || d == QChar::DirPDF)
			text[i] = nothing;
		else if (d == QChar::DirLRI || d == QChar::DirRLI || d == QChar::DirFSI)
			open << i;
		else if (d == QChar::DirPDI && open.isEmpty())
			text[i] = nothing;
		else if (d == QChar::DirPDI)
			open.removeLast();
		else if (text.at(i) == QLatin1Char('\n')) { /* each line is a paragraph, and ends what it began */
			for (const int at : std::as_const(open))
				text[at] = nothing;
			open.clear();
		}
	}
	for (const int at : std::as_const(open))
		text[at] = nothing;
	return text;
}

/* AS IT WAS, without what it was set apart by: for what is copied from a row, or goes to a log. */
inline QString fzn_not_apart(QString text)
{
	return text.remove(FZN_APART_FROM).remove(FZN_APART_TO);
}

/* WHETHER IT HAS TO BE SET APART: anything in it that runs to the left, in a program that runs to the
 * right; and any letter or number in one that runs to the left, whose sentences are not all in its own
 * language, and would run as the name they begin with does. */
inline bool fzn_runs_against(const QString &text)
{
	const bool mirrored = QGuiApplication::isRightToLeft();

	for (const uint c : text.toUcs4()) {
		const QChar::Direction d = QChar::direction(c);

		if (d == QChar::DirR || d == QChar::DirAL || d == QChar::DirAN || (mirrored && (d == QChar::DirL || d == QChar::DirEN)))
			return true;
	}
	return false;
}

/* SOMEBODY'S WORDS AS THEY ARE PUT AMONG THE PROGRAM'S. Of several lines each is apart, after the
 * spaces it is set in by. `at`, where given, is a place in the text and is moved to where it is now. */
inline QString fzn_own_way(const QString &said, int *at = nullptr)
{
	const QString text = fzn_turned_by_nothing(said);

	if (!fzn_runs_against(text))
		return text;
	QStringList lines = text.split(QLatin1Char('\n'));
	const int was = at ? *at : 0;
	int from = 0;

	for (QString &line : lines) {
		int in = 0;

		while (in < line.size() && line.at(in) == QLatin1Char(' '))
			in++;
		const int size = (int)line.size();
		if (in < size) {
			line = line.left(in) + FZN_APART_FROM + line.mid(in) + FZN_APART_TO;
			if (at)
				*at += (was >= from + in) + (was >= from + size + 1);
		}
		from += size + 1;
	}
	return lines.join(QLatin1Char('\n'));
}

/* THE SAME OF A FIRST LINE ALONE, that more of the program's words stand before: the lines under it
 * are paragraphs of their own. */
inline QString fzn_own_way_begun(const QString &text)
{
	const qsizetype end = text.indexOf(QLatin1Char('\n'));

	return end < 0 ? fzn_own_way(text) : fzn_own_way(text.left(end)) + text.mid(end);
}

/* NAMES ONE AFTER ANOTHER, each apart. */
inline QStringList fzn_own_ways(QStringList names)
{
	for (QString &name : names)
		name = fzn_own_way(name);
	return names;
}

/* ROWS AND CELLS THAT ARE A NAME, or something else of a person's alone: drawn apart, and held as they
 * are, since a view asks the node by what the row holds. A list's text runs as the program does, so a
 * name that ends in a number or a bracket had it at the wrong end. */
class fzn_own_way_delegate : public QStyledItemDelegate {
      public:
	using QStyledItemDelegate::QStyledItemDelegate;
	QString displayText(const QVariant &value, const QLocale &locale) const override
	{
		return value.userType() == QMetaType::QString ? QStyledItemDelegate::displayText(fzn_own_way(value.toString()), locale)
		                                              : QStyledItemDelegate::displayText(value, locale);
	}
};

inline void fzn_rows_own_way(QAbstractItemView *rows) { rows->setItemDelegate(new fzn_own_way_delegate(rows)); }

/* WORDS LAID OUT, each paragraph running as it runs itself and beginning at that side: what a bubble
 * draws. Measured and drawn by the one layout. */
class fzn_paragraphs {
      public:
	/* `styles` in the whole text. How wide and how tall it came to, no wider than `width`. */
	QSizeF lay(const QString &text, const QFont &font, qreal width, const QVector<QTextLayout::FormatRange> &styles)
	{
		const qreal leading = QFontMetricsF(font).leading();
		qreal y = 0, across = 0;
		int from = 0;

		m_laid.clear();
		for (const QString &said : text.split(QLatin1Char('\n'))) {
			auto one = std::make_unique<laid>();
			QTextOption how;
			const bool left = fzn_way_of(said) == Qt::LeftToRight;

			how.setTextDirection(left ? Qt::LeftToRight : Qt::RightToLeft);
			how.setAlignment((left ? Qt::AlignLeft : Qt::AlignRight) | Qt::AlignAbsolute);
			how.setWrapMode(QTextOption::WrapAtWordBoundaryOrAnywhere);
			one->from = from;
			one->size = (int)said.size();
			one->words.setText(said);
			one->words.setFont(font);
			one->words.setTextOption(how);
			one->words.setFormats(of(*one, styles));
			one->words.beginLayout();
			for (QTextLine line = one->words.createLine(); line.isValid(); line = one->words.createLine()) {
				line.setLineWidth(width);
				if (y > 0)
					y += leading;
				line.setPosition(QPointF(0, y));
				y += line.height();
				across = qMax(across, line.naturalTextWidth());
			}
			one->words.endLayout();
			from += one->size + 1;
			m_laid.push_back(std::move(one));
		}
		return QSizeF(across, y);
	}
	void draw(QPainter *p, const QPointF &at, const QVector<QTextLayout::FormatRange> &marked = {}) const
	{
		for (const auto &one : m_laid)
			one->words.draw(p, at, of(*one, marked));
	}

      private:
	struct laid {
		QTextLayout words;
		int from = 0, size = 0;
	};
	/* WHAT OF THE WHOLE TEXT'S falls in one paragraph, counted from where it begins. */
	static QVector<QTextLayout::FormatRange> of(const laid &one, const QVector<QTextLayout::FormatRange> &all)
	{
		QVector<QTextLayout::FormatRange> out;

		for (QTextLayout::FormatRange r : all) {
			const int begin = qMax(r.start, one.from), end = qMin(r.start + r.length, one.from + one.size);

			if (begin >= end)
				continue;
			r.start = begin - one.from;
			r.length = end - begin;
			out << r;
		}
		return out;
	}
	std::vector<std::unique_ptr<laid>> m_laid;
};

#endif /* FZN_GUI_OWN_WAY_H */
