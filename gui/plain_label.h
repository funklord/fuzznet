/* A LABEL THAT SHOWS ITS WORDS AS WORDS, sec 1506: a QLabel left on
 * Qt::AutoText turns to rich text by itself when its text merely looks
 * like markup, so whoever named a file, a contact or a group restyled
 * the line that quoted it -- "<b>RICHMARK</b> a file" made a question
 * bold (fuzzypickles, inbox 20261127T0527Z). Every label in gui/ is made
 * here, plain; `make style` refuses a `new QLabel(` anywhere else. The
 * two forms are QLabel's own, so the call reads as the constructor did.
 *
 * And a tooltip carrying somebody else's words: Qt shows it as rich text
 * on the same guess, so `fzn_plain_tip` escapes one that looks like
 * markup -- it then shows literally, its line breaks kept.
 *
 * Header-only, with no Q_OBJECT, so a host needs no moc for it. */

#ifndef FZN_GUI_PLAIN_LABEL_H
#define FZN_GUI_PLAIN_LABEL_H

#include <QEvent>
#include <QFormLayout>
#include <QLabel>
#include <QString>
#include <QTextDocument>

/* AND ONE WITH NOTHING TO SAY TAKES NO HEIGHT, sec 1876: the line a view answers on stood
 * empty until it did, a gap in the page each time. */
class fzn_label : public QLabel {
public:
	using QLabel::QLabel;
	QSize sizeHint() const override { return silent() ? QSize(0, 0) : QLabel::sizeHint(); }
	QSize minimumSizeHint() const override { return silent() ? QSize(0, 0) : QLabel::minimumSizeHint(); }
	int heightForWidth(int width) const override { return silent() ? 0 : QLabel::heightForWidth(width); }

protected:
	/* AT THE SIDE THE PROGRAM BEGINS, whatever its words are, sec 2370. QLabel sets each at the side
	 * its own words begin, so a name in Hebrew stood in an English program at the far side from its
	 * picture, and one in Latin letters did in a program that runs to the left. Only where it was
	 * left at its beginning: one set in the middle or at an end stays there. */
	bool event(QEvent *event) override
	{
		if (event->type() == QEvent::Polish || event->type() == QEvent::LayoutDirectionChange) {
			const Qt::Alignment is = alignment(), across = is & Qt::AlignHorizontal_Mask;

			if (!across || across == Qt::AlignLeft || across == m_begins) {
				m_begins = (layoutDirection() == Qt::LeftToRight ? Qt::AlignLeft : Qt::AlignRight) | Qt::AlignAbsolute;
				setAlignment((is & ~Qt::AlignHorizontal_Mask) | m_begins);
			}
		}
		return QLabel::event(event);
	}

private:
	Qt::Alignment m_begins;
	bool silent() const { return text().isEmpty() && pixmap(Qt::ReturnByValue).isNull(); }
};

static inline QLabel *fzn_plain_label(QWidget *parent = nullptr)
{
	QLabel *l = new fzn_label(parent);
	l->setTextFormat(Qt::PlainText);
	return l;
}

static inline QLabel *fzn_plain_label(const QString &text, QWidget *parent = nullptr)
{
	QLabel *l = new fzn_label(parent);
	l->setTextFormat(Qt::PlainText);
	l->setText(text);
	return l;
}

/* WORDS OF SEVERAL, on a line of their own: they go on under themselves where one line is too short.
 * With large letters a heading was wider than the phone, and made the page as wide. */
static inline QLabel *fzn_plain_sentence(const QString &text, QWidget *parent = nullptr)
{
	QLabel *l = fzn_plain_label(text, parent);

	l->setWordWrap(true);
	return l;
}

/* WHAT A FIELD IS, AND THE FIELD beside it, or under it where the two are wider than the page: on a
 * phone with large letters they were, and the page with them. */
static inline QFormLayout *fzn_field_row(QLabel *what, QWidget *field)
{
	auto *row = new QFormLayout;

	row->setRowWrapPolicy(QFormLayout::WrapLongRows);
	row->setFieldGrowthPolicy(QFormLayout::AllNonFixedFieldsGrow);
	row->setContentsMargins(0, 0, 0, 0); /* qtty-allow: none at all, in pixels or cells */
	row->addRow(what, field);
	return row;
}

static inline QString fzn_plain_tip(const QString &text)
{
	return Qt::mightBeRichText(text)
	               ? QStringLiteral("<p style='white-space:pre-wrap'>") + text.toHtmlEscaped() + QStringLiteral("</p>")
	               : text;
}

#endif
