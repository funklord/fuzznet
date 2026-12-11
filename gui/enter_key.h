/*
 * WHAT A PHONE'S ENTER IS, sec 1762, for a field whose Return does something.
 * Android's keyboard asks the field, and Qt answers "next" wherever another
 * widget of the window is below it (qlineedit.cpp, QTBUG-61652), so that Enter
 * under a line with a Send button moved to the button beside it and sent
 * nothing. `fzn_enter_key(line, Qt::EnterKeySend)` has it say Send, and be a
 * Return. A keyboard of keys has none of this, and nothing changes there.
 *
 * Header-only, with no Q_OBJECT, so a host needs no moc for it.
 */
#ifndef FZN_GUI_ENTER_KEY_H
#define FZN_GUI_ENTER_KEY_H

#include <QEvent>
#include <QInputMethodQueryEvent>
#include <QLineEdit>
#include <QObject>

class fzn_enter_key_filter : public QObject {
      public:
	fzn_enter_key_filter(QLineEdit *line, Qt::EnterKeyType key) : QObject(line), m_key(key)
	{
		line->installEventFilter(this);
	}

      protected:
	bool eventFilter(QObject *line, QEvent *event) override
	{
		if (event->type() != QEvent::InputMethodQuery || m_asking)
			return false;
		auto *query = static_cast<QInputMethodQueryEvent *>(event);
		if (!(query->queries() & Qt::ImEnterKeyType))
			return false;
		/* THE FIELD'S OWN ANSWERS FIRST, and this one in place of its. */
		m_asking = true;
		(void)line->event(event);
		m_asking = false;
		query->setValue(Qt::ImEnterKeyType, QVariant::fromValue(m_key));
		return true;
	}

      private:
	Qt::EnterKeyType m_key;
	bool m_asking = false;
};

static inline void fzn_enter_key(QLineEdit *line, Qt::EnterKeyType key)
{
	(void)new fzn_enter_key_filter(line, key);
}

#endif /* FZN_GUI_ENTER_KEY_H */
