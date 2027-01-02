/*
 * gui/words_button.h -- a button whose words go on in a second line where one is too short, sec 2370.
 *
 * A QPushButton is never narrower than its words on one line: "Let a device on this network find this
 * host" took 365 px with letters half as large again, on a phone 320 wide, and the page was as wide as
 * it, with every row's far end off the screen. qtkit_wrapping_check is the same for a box to tick.
 *
 * For a button alone on its line: in a row of several a flow layout wraps the row.
 *
 * Header-only, with no Q_OBJECT.
 */
#ifndef FZN_GUI_WORDS_BUTTON_H
#define FZN_GUI_WORDS_BUTTON_H

#include <QPushButton>
#include <QStringList>
#include <QStyleOptionButton>

class fzn_words_button : public QPushButton {
      public:
	explicit fzn_words_button(const QString &text, QWidget *parent = nullptr) : QPushButton(text, parent)
	{
		QSizePolicy policy(QSizePolicy::Preferred, QSizePolicy::Minimum, QSizePolicy::PushButton);

		policy.setHeightForWidth(true);
		setSizePolicy(policy);
	}

	/* ON ONE LINE, as it would rather be. */
	QSize sizeHint() const override
	{
		m_hinting = true;
		const QSize hint = QPushButton::sizeHint();
		m_hinting = false;
		return hint;
	}
	/* NOT NARROWER THAN ITS LONGEST WORD, nor than sixteen letters: a word to a line is no sentence. */
	QSize minimumSizeHint() const override
	{
		QSize least = sizeHint();
		int word = 16 * fontMetrics().averageCharWidth();

		for (const QString &w : text().split(QLatin1Char(' ')))
			word = qMax(word, wide(w));
		least.setWidth(qMin(least.width(), least.width() - wide(text()) + word));
		return least;
	}
	bool hasHeightForWidth() const override { return true; }
	int heightForWidth(int width) const override
	{
		return sizeHint().height() + (int)lines(width).count(QLatin1Char('\n')) * fontMetrics().lineSpacing();
	}

      protected:
	void initStyleOption(QStyleOptionButton *option) const override
	{
		QPushButton::initStyleOption(option);
		/* ITS HINT IS FOR ONE LINE, and asks here too. */
		if (!m_hinting)
			option->text = lines(width());
	}

      private:
	mutable bool m_hinting = false;

	int wide(const QString &words) const { return fontMetrics().size(Qt::TextShowMnemonic, words).width(); }
	QString lines(int width) const
	{
		const int room = width - sizeHint().width() + wide(text());
		QStringList out;
		QString line;

		if (wide(text()) <= room)
			return text();
		for (const QString &word : text().split(QLatin1Char(' '))) {
			const QString longer = line.isEmpty() ? word : line + QLatin1Char(' ') + word;

			if (!line.isEmpty() && wide(longer) > room) {
				out << line;
				line = word;
			} else {
				line = longer;
			}
		}
		out << line;
		return out.join(QLatin1Char('\n'));
	}
};

#endif /* FZN_GUI_WORDS_BUTTON_H */
