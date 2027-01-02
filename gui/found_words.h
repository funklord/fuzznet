/*
 * gui/found_words.h -- the words that were looked for, marked where they stand
 * in what was found, sec 2154.
 *
 * WHICH ARE MARKED is the search's own judgement (search/words.h, sec 1287): the
 * same word, another ending of it, or one the last word typed only begins; and
 * a word as common as "the" only where nothing else was typed. So what is marked
 * is why the line was found.
 *
 * HOW: the ink and the ground change places, as a terminal's pager does it. The
 * two already read well on each other whatever the palette and whichever of a
 * line, a bubble or a chosen row it stands in, where a colour of its own would
 * need measuring on every one of them; and a terminal shows it as it is.
 *
 * Header-only, with no Q_OBJECT.
 */
#ifndef FZN_GUI_FOUND_WORDS_H
#define FZN_GUI_FOUND_WORDS_H

extern "C" {
#include "../search/words.h"
}

#include <QApplication>
#include <QByteArray>
#include <QPainter>
#include <QString>
#include <QStyle>
#include <QStyledItemDelegate>
#include <QTextLayout>
#include <QVector>

#include <string.h>

/* EACH PLACE IN `text` THAT ANSWERS `looked_for`, in order. */
inline QVector<QTextLayout::FormatRange> fzn_found_in(const QString &text, const QString &looked_for, const QColor &ink,
                                                      const QColor &ground)
{
	QVector<QTextLayout::FormatRange> out;
	const QByteArray typed = looked_for.toUtf8();
	fzn_search_words_t q;
	bool telling = false;

	fzn_search_words_of(typed.constData(), (size_t)typed.size(), &q);
	for (size_t i = 0; i < q.n; i++)
		telling = telling || !fzn_search_common_word(q.buf + q.at[i], q.len[i]);
	/* A WORD'S CHARACTER, or an apostrophe within one; past ASCII all but
	 * spaces and marks, a pair of surrogates among them. */
	const auto of_a_word = [&text](int i) {
		const QChar c = text.at(i);

		if (c == QLatin1Char('\'') || c.unicode() == 0x2019u)
			return i > 0 && i + 1 < text.size() && text.at(i - 1).isLetterOrNumber() && text.at(i + 1).isLetterOrNumber();
		return c.unicode() < 0x80u ? c.isLetterOrNumber() : !c.isSpace() && !c.isPunct();
	};
	for (int from = 0, to; q.n && from < text.size(); from = to + 1) {
		for (to = from; to < text.size() && of_a_word(to); to++)
			;
		if (to == from)
			continue;
		const QByteArray word = text.mid(from, to - from).toUtf8();
		fzn_search_words_t w;
		bool found = false;

		fzn_search_words_of(word.constData(), (size_t)word.size(), &w);
		for (size_t k = 0; k < w.n && !found; k++)
			for (size_t i = 0; i < q.n && !found; i++) {
				const char *have = w.buf + w.at[k], *want = q.buf + q.at[i];

				if (telling && fzn_search_common_word(want, q.len[i]))
					continue;
				found = fzn_search_same_word(have, w.len[k], want, q.len[i])
				        || (i + 1u == q.n && q.open_end && w.len[k] >= q.len[i] && (q.len[i] >= 2u || q.n > 1u)
				            && !memcmp(have, want, q.len[i]));
			}
		if (!found)
			continue;
		QTextLayout::FormatRange at;
		at.start = from;
		at.length = to - from;
		at.format.setForeground(ground);
		at.format.setBackground(ink);
		out << at;
	}
	return out;
}

/* THE WORDS OF AN ITEM VIEW'S ROW LAID OUT in `room`, as the style wraps them, `styles` in
 * them; how tall they are. */
inline qreal fzn_lay_row(QTextLayout &layout, const QStyleOptionViewItem &opt, int room,
                         const QVector<QTextLayout::FormatRange> &styles)
{
	/* AS THE STYLE LAYS THE ROWS BESIDE IT, sec 2370: the way the program runs. Left to its first
	 * letter, a row turned round as a word in it was marked. */
	QTextOption how(QStyle::visualAlignment(opt.direction, Qt::AlignLeft) | Qt::AlignAbsolute | Qt::AlignTop);
	qreal y = 0;

	how.setTextDirection(opt.direction);
	how.setWrapMode(opt.features & QStyleOptionViewItem::WrapText ? QTextOption::WordWrap : QTextOption::ManualWrap);
	layout.setTextOption(how);
	layout.setFormats(styles);
	layout.beginLayout();
	for (QTextLine line = layout.createLine(); line.isValid(); line = layout.createLine()) {
		line.setLineWidth(room);
		line.setPosition(QPointF(0, y));
		y += line.height();
	}
	layout.endLayout();
	return y;
}

/* AN ITEM VIEW'S ROW as the style draws it, `opt` filled, with what was looked
 * for marked from its `from`th character on, and `styles` in its words (sec 2273). The style
 * draws all but the words, which keep their room; they are drawn over it as it lays them out. */
inline void fzn_paint_found(QPainter *p, const QStyleOptionViewItem &opt, const QString &looked_for, int from,
                            const QVector<QTextLayout::FormatRange> &styles = {})
{
	const QWidget *w = opt.widget;
	const QStyle *style = w ? w->style() : QApplication::style();
	const QPalette::ColorGroup group = !(opt.state & QStyle::State_Enabled)  ? QPalette::Disabled
	                                   : opt.state & QStyle::State_Active ? QPalette::Active
	                                                                      : QPalette::Inactive;
	const bool chosen = opt.state & QStyle::State_Selected;
	const QColor ink = opt.palette.color(group, chosen ? QPalette::HighlightedText : QPalette::Text),
	             ground = opt.palette.color(group, chosen ? QPalette::Highlight : QPalette::Base);
	QVector<QTextLayout::FormatRange> marked = fzn_found_in(opt.text.mid(from), looked_for, ink, ground);

	if (marked.isEmpty() && styles.isEmpty()) {
		style->drawControl(QStyle::CE_ItemViewItem, &opt, p, w);
		return;
	}
	for (QTextLayout::FormatRange &m : marked)
		m.start += from;

	QStyleOptionViewItem bare = opt;
	for (QPalette::ColorRole role : { QPalette::Text, QPalette::HighlightedText })
		bare.palette.setColor(group, role, Qt::transparent);
	style->drawControl(QStyle::CE_ItemViewItem, &bare, p, w);
	/* ITS BOX AGAIN, whose tick a style draws in the words' colour, and so in none. */
	if (opt.features & QStyleOptionViewItem::HasCheckIndicator) {
		QStyleOptionViewItem box = opt;

		box.rect = style->subElementRect(QStyle::SE_ItemViewItemCheckIndicator, &opt, w);
		box.state &= ~(QStyle::State_HasFocus | QStyle::State_On | QStyle::State_Off);
		box.state |= opt.checkState == Qt::Checked ? QStyle::State_On : QStyle::State_Off;
		style->drawPrimitive(QStyle::PE_IndicatorItemViewItemCheck, &box, p, w);
	}

	const int margin = style->pixelMetric(QStyle::PM_FocusFrameHMargin, nullptr, w) + 1;
	const QRect room = style->subElementRect(QStyle::SE_ItemViewItemText, &opt, w).adjusted(margin, 0, -margin, 0);
	QString text = opt.text;
	QTextLayout layout(text.replace(QLatin1Char('\n'), QChar::LineSeparator), opt.font);
	const qreal y = fzn_lay_row(layout, opt, room.width(), styles);
	p->save();
	p->setClipRect(opt.rect);
	p->setPen(ink);
	layout.draw(p, QPointF(room.left(), room.top() + qMax(0.0, (room.height() - y) / 2)), marked);
	p->restore();
}

/* A LIST'S ROWS SO MARKED: `looked_for` as last given, and ROLE_FROM on a row
 * where its first characters are not what was searched -- when it was said. */
class fzn_found_delegate : public QStyledItemDelegate {
      public:
	using QStyledItemDelegate::QStyledItemDelegate;
	static constexpr int ROLE_FROM = Qt::UserRole + 77;
	QString looked_for;

	void paint(QPainter *p, const QStyleOptionViewItem &option, const QModelIndex &index) const override
	{
		QStyleOptionViewItem opt = option;

		if (looked_for.isEmpty()) {
			QStyledItemDelegate::paint(p, option, index);
			return;
		}
		initStyleOption(&opt, index);
		fzn_paint_found(p, opt, looked_for, index.data(ROLE_FROM).toInt());
	}
};

#endif /* FZN_GUI_FOUND_WORDS_H */
