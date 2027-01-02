/*
 * gui/combo.h -- the chooser every view here makes, sec 1357.
 *
 * On Android a QComboBox's list is a Qt::Popup, a second top-level window,
 * and Qt 6.12's Android plugin aborts a Widgets app that makes one while an
 * accessibility service runs -- TalkBack among them, so the person who needs
 * the screen read to them loses the app on opening a chooser (fuzzypickles'
 * finding, measured in hydra for a QMenu, a Qt::Popup and a QDialog). A host
 * that shows its choosers inside its own window -- fuzzypickles lists the rows
 * in a sheet -- could not reach these views' combos from outside: TalkBack
 * opens a combo through its accessibility action, which calls `showPopup()`
 * itself.
 *
 * So every view makes an `fzn_combo_box`, and a host may set one hook for all
 * of them: handed the combo, it shows the choice its own way and answers
 * true, or answers false for the ordinary list. With no hook set it is a
 * QComboBox. Header-only, so a view's test links nothing more.
 *
 * WHAT A SCREEN READER IS TOLD OF ONE, sec 2450: what it chooses, and what is
 * chosen. Everywhere but on Windows and macOS Qt gives the choice for its name
 * and its `accessibleName` to nobody, leaving the question to a label whose
 * buddy it is: "Exactly", "on", "for good", and not of what. So the name here is
 * both, "How long the new code is good for: Good for a week", and told anew as
 * another is chosen.
 *
 * A chooser filled again at each refresh, sec 1735, is qtkit_fill_combo's
 * (sec 2045): it waits while the list, a sheet or somebody's typing is open.
 */
#ifndef FZN_GUI_COMBO_H
#define FZN_GUI_COMBO_H

#include <QAbstractItemView>
#include <QAccessible>
#include <QAccessibleWidget>
#include <QComboBox>
#include <QLineEdit>

#include <functional>

class fzn_combo_box : public QComboBox {
public:
	/* True when the host showed the choice itself; false for Qt's list. */
	using popup_fn = std::function<bool(QComboBox *)>;

	explicit fzn_combo_box(QWidget *parent = nullptr) : QComboBox(parent)
	{
		static const bool told_of = (QAccessible::installFactory(&fzn_combo_box::tell), true);

		(void)told_of;
		/* ONE SOMEBODY IS AT: what a poll changes elsewhere is not said over them. */
		QObject::connect(this, &QComboBox::currentTextChanged, this, [this]() {
			if (!hasFocus())
				return;
			QAccessibleEvent event(this, QAccessible::NameChanged);
			QAccessible::updateAccessibility(&event);
		});
	}

	/* ONE HOOK FOR EVERY VIEW's combos, set before or after they are made:
	 * read at each opening. An empty function clears it. */
	static void set_popup(popup_fn hook) { popup_hook() = std::move(hook); }

	void showPopup() override
	{
		if (popup_hook() && popup_hook()(this))
			return;
		QComboBox::showPopup();
	}

private:
	class told : public QAccessibleWidget {
	public:
		explicit told(fzn_combo_box *of) : QAccessibleWidget(of, QAccessible::ComboBox), m_of(of) {}
		QString text(QAccessible::Text what) const override
		{
			const QString asked = QAccessibleWidget::text(QAccessible::Name), chosen = m_of->currentText();

			if (what == QAccessible::Value)
				return chosen;
			if (what != QAccessible::Name)
				return QAccessibleWidget::text(what);
			return asked.isEmpty() || asked == chosen ? chosen
			       : chosen.isEmpty()                 ? asked
			                                          : QObject::tr("%1: %2").arg(asked, chosen);
		}
		QAccessible::State state() const override
		{
			QAccessible::State s = QAccessibleWidget::state();

			s.expandable = true;
			s.expanded = m_of->view()->isVisible();
			s.editable = m_of->isEditable();
			return s;
		}
		/* THE LIST, and the line where it is typed in, as Qt has them. */
		int childCount() const override { return m_of->isEditable() ? 2 : 1; }
		QAccessibleInterface *child(int i) const override
		{
			return i == 0                         ? QAccessible::queryAccessibleInterface(m_of->view())
			       : i == 1 && m_of->isEditable() ? QAccessible::queryAccessibleInterface(m_of->lineEdit())
			                                      : nullptr;
		}
		int indexOfChild(const QAccessibleInterface *of) const override
		{
			return !of                                                     ? -1
			       : of->object() == m_of->view()                          ? 0
			       : m_of->isEditable() && of->object() == m_of->lineEdit() ? 1
			                                                               : -1;
		}
		QStringList actionNames() const override { return { showMenuAction(), pressAction() }; }
		void doAction(const QString &name) override
		{
			if (name != showMenuAction() && name != pressAction())
				return;
			if (m_of->view()->isVisible())
				m_of->hidePopup();
			else
				m_of->showPopup();
		}

	private:
		fzn_combo_box *m_of;
	};
	static QAccessibleInterface *tell(const QString &, QObject *object)
	{
		auto *of = dynamic_cast<fzn_combo_box *>(object);

		return of ? new told(of) : nullptr;
	}

	static popup_fn &popup_hook()
	{
		static popup_fn hook;
		return hook;
	}
};

#endif
