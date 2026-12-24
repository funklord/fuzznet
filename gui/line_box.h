/*
 * THE LINE BEING WRITTEN, sec 1775: words over as many lines as they take, the
 * box growing with them to a few and scrolling past that. Return sends and
 * Shift+Return is a new line, as messengers have it on a desktop; a phone's Enter
 * is its Send (sec 1762), and what is pasted keeps its lines on both.
 *
 * NAMED AS QLineEdit NAMES THEM, so a caller reads the same. What is told goes by
 * functions: NO Q_OBJECT AND THEREFORE NO moc.
 */
#ifndef FZN_GUI_LINE_BOX_H
#define FZN_GUI_LINE_BOX_H

#include <QAbstractTextDocumentLayout>
#include <QInputMethodEvent>
#include <QKeyEvent>
#include <QMimeData>
#include <QPlainTextEdit>
#include <QScrollBar>
#include <QTextBlock>
#include <QTextDocument>

#include <functional>

/* The most rows shown before it scrolls. */
#define FZN_LINE_BOX_ROWS 5

class fzn_line_box : public QPlainTextEdit {
      public:
	explicit fzn_line_box(QWidget *parent) : QPlainTextEdit(parent)
	{
		setTabChangesFocus(true);
		setVerticalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
		setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
		setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);
		/* A PHONE'S KEYBOARD gives a field of several lines a Return that makes
		 * one, and no Send. */
		setInputMethodHints(inputMethodHints() & ~Qt::ImhMultiLine);
		connect(this, &QPlainTextEdit::textChanged, [this]() { changed(); });
	}

	QString text() const { return toPlainText(); }
	void setText(const QString &text)
	{
		m_setting = true;
		setPlainText(text);
		moveCursor(QTextCursor::End);
		m_setting = false;
	}
	void setMaxLength(int most) { m_most = most; }
	/* A HINT CHANGED IS SHOWN (sec 2015): QPlainTextEdit repaints its
	 * viewport only as a hint appears or goes, so "Recording, 0:00" stood
	 * still on a phone while the seconds went on under it. */
	void setPlaceholderText(const QString &hint)
	{
		QPlainTextEdit::setPlaceholderText(hint);
		viewport()->update();
	}
	/* A PERSON'S EDIT, and not what was set. */
	void on_edited(std::function<void()> told) { m_edited = std::move(told); }
	void on_send(std::function<void()> told) { m_send = std::move(told); }
	/* WHAT IS PASTED OR DROPPED that may be no words: taken where this says so. */
	void on_other(std::function<bool(const QMimeData *)> takes) { m_other = std::move(takes); }

	QSize sizeHint() const override { return QSize(QPlainTextEdit::sizeHint().width(), tall()); }
	QSize minimumSizeHint() const override { return QSize(40, tall()); }

      protected:
	void keyPressEvent(QKeyEvent *event) override
	{
		if ((event->key() == Qt::Key_Return || event->key() == Qt::Key_Enter)
		    && !(event->modifiers() & Qt::ShiftModifier)) {
			event->accept();
			if (m_send)
				m_send();
			return;
		}
		QPlainTextEdit::keyPressEvent(event);
	}
	bool canInsertFromMimeData(const QMimeData *what) const override
	{
		return what->hasImage() || what->hasUrls() || QPlainTextEdit::canInsertFromMimeData(what);
	}
	void insertFromMimeData(const QMimeData *what) override
	{
		if (!m_other || !m_other(what))
			QPlainTextEdit::insertFromMimeData(what);
	}
	void resizeEvent(QResizeEvent *event) override
	{
		QPlainTextEdit::resizeEvent(event);
		grow();
	}

      private:
	/* The rows the words take as they wrap now. */
	int rows() const
	{
		int n = 0;

		for (QTextBlock b = document()->begin(); b.isValid() && n <= FZN_LINE_BOX_ROWS; b = b.next())
			n += qMax(1, b.layout() ? b.layout()->lineCount() : 1);
		return qMax(1, n);
	}
	int tall() const
	{
		return qMin(rows(), FZN_LINE_BOX_ROWS) * fontMetrics().lineSpacing() + 2 * (int)document()->documentMargin()
		       + 2 * frameWidth() + 2;
	}
	void grow()
	{
		const int now = tall();

		setVerticalScrollBarPolicy(rows() > FZN_LINE_BOX_ROWS ? Qt::ScrollBarAsNeeded : Qt::ScrollBarAlwaysOff);
		if (now == m_tall)
			return;
		m_tall = now;
		updateGeometry();
	}
	void changed()
	{
		if (m_most > 0 && toPlainText().size() > m_most) {
			const QSignalBlocker quiet(this);
			setPlainText(toPlainText().left(m_most));
			moveCursor(QTextCursor::End);
		}
		grow();
		if (!m_setting && m_edited)
			m_edited();
	}

	std::function<void()> m_edited, m_send;
	std::function<bool(const QMimeData *)> m_other;
	int m_most = 0, m_tall = 0;
	bool m_setting = false;
};

#endif
