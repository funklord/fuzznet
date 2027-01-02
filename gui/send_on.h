/*
 * gui/send_on.h -- whom lines are sent on to, sec 2291: every conversation with a box to
 * tick, so that one thing goes to several people at once, and what came of each.
 *
 * In the lines' place, as a poll's page is (poll_view.h), and never a window of its own. It
 * was a menu of every contact, which took one and could not be looked through.
 *
 * Header-only, with no Q_OBJECT, so a host needs no moc for it.
 */
#ifndef FZN_GUI_SEND_ON_H
#define FZN_GUI_SEND_ON_H

#include "compact.h"
#include "conversation_name.h"
#include "plain_label.h"
#include "type_here.h"
#include "own_way.h"

#include <qtkit/qtkit_announce.h>
#include <qtkit/qtkit_flow_layout.h>
#include <qtkit/qtkit_list.h>

#include <QByteArray>
#include <QKeyEvent>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QLocale>
#include <QPushButton>
#include <QStringList>
#include <QVBoxLayout>
#include <QVector>
#include <QWidget>

#include <functional>
#include <utility>

/* WHERE A LINE MAY GO: a contact by name or a group by `@NAME`, and whose the name is. */
struct fzn_send_place {
	QString name;
	QByteArray key;
};

class fzn_send_on : public QWidget {
      public:
	explicit fzn_send_on(QWidget *parent = nullptr) : QWidget(parent)
	{
		auto *col = new QVBoxLayout(this);
		auto *row = new qtkit_flow_layout(nullptr, -1, -1, -1);

		fzn_no_margins(col);
		m_said = fzn_plain_label(this);
		m_said->setWordWrap(true);
		m_find = new QLineEdit(this);
		m_find->setPlaceholderText(tr("Find a conversation"));
		m_find->setAccessibleName(tr("Find a conversation"));
		m_find->setClearButtonEnabled(true);
		qtkit_name_clear_button(m_find);
		m_list = new QListWidget(this);
		m_list->setAccessibleName(tr("Whom to send it on to"));
		m_list->setWordWrap(true);
		m_list->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
		m_to = fzn_plain_label(this);
		m_to->setWordWrap(true);
		/* NOT "Send" ALONE, which the button beside the words is. */
		m_go = new QPushButton(tr("Send on"), this);
		m_cancel = new QPushButton(tr("Cancel"), this);
		row->addWidget(m_go);
		row->addWidget(m_cancel);
		col->addWidget(m_said);
		col->addWidget(m_find);
		col->addWidget(m_list, 1);
		col->addWidget(m_to);
		col->addLayout(row);
		/* TICKED BY THE ROW, wherever it is pressed, and by Space or Return; not by its box as
		 * well, which would undo it. */
		connect(m_list, &QListWidget::itemClicked, [this](QListWidgetItem *item) { tick(item); });
		qtkit_open_by_keys(m_list, [this](const QModelIndex &at) { tick(m_list->item(at.row())); });
		qtkit_find_by_keys(m_find, m_list, [this](const QModelIndex &at) { tick(m_list->item(at.row())); });
		connect(m_find, &QLineEdit::textChanged, [this]() { look(); });
		connect(m_go, &QPushButton::clicked, [this]() { (void)send(); });
		connect(m_cancel, &QPushButton::clicked, [this]() { close_it(); });
		hide();
	}

	void on_open(std::function<void(bool on)> open) { m_open = std::move(open); }
	/* "SEND ON" PRESSED, the ones ticked in the order they stand. */
	void on_send(std::function<void(const QVector<fzn_send_place> &to)> send) { m_send = std::move(send); }

	/* `ask` WHAT IS SENT, and `places` where it may go, none of them ticked. */
	void open(const QString &ask, const QVector<fzn_send_place> &places)
	{
		m_places = places;
		m_find->clear();
		m_list->clear();
		for (const fzn_send_place &p : places) {
			QString shown = fzn_conversation_name(p.name);

			/* TWO BY ONE NAME told apart by whose each is. */
			for (const fzn_send_place &other : places)
				if (&other != &p && other.name == p.name) {
					shown = tr("%1 (key %2)").arg(fzn_own_way(shown), QString::fromLatin1(p.key.left(4).toHex()));
					break;
				}
			auto *item = new QListWidgetItem(shown, m_list);
			item->setFlags(item->flags() & ~Qt::ItemIsUserCheckable);
			item->setData(SHOWN, shown);
			put(item, false);
		}
		/* A FEW ARE ALL IN SIGHT. */
		m_find->setVisible(places.size() > FEW);
		m_said->setText(ask);
		sending(false);
		show();
		if (m_open)
			m_open(true);
		m_list->setFocus();
		qtkit_announce(m_list, ask);
	}
	bool opened() const { return !isHidden(); }
	void close_it()
	{
		if (isHidden())
			return;
		hide();
		if (m_open)
			m_open(false);
		m_list->clear();
		m_places.clear();
	}

	/* WHILE IT GOES nothing else is chosen, and Cancel is Stop. */
	void sending(bool on)
	{
		m_going = on;
		m_cancel->setText(on ? tr("Stop") : tr("Cancel"));
		m_cancel->setAccessibleName(on ? tr("Stop sending it on") : tr("Send it on to nobody"));
		m_find->setEnabled(!on);
		m_list->setEnabled(!on);
		say_to();
	}
	/* WHAT CAME OF IT: the ones it did not reach stay ticked, `why` said over them. */
	void left(const QVector<fzn_send_place> &to, const QString &why)
	{
		for (int i = 0; i < m_list->count(); i++) {
			bool on = false;

			for (const fzn_send_place &p : to)
				on |= p.name == m_places[i].name && p.key == m_places[i].key;
			put(m_list->item(i), on);
		}
		m_said->setText(why);
		sending(false);
	}

	/* WHAT A PERSON DOES, public because a headless test cannot click. */
	bool choose(const QString &shown)
	{
		for (int i = 0; i < m_list->count(); i++)
			if (m_list->item(i)->data(SHOWN).toString() == shown && !m_list->item(i)->isHidden()) {
				tick(m_list->item(i));
				return true;
			}
		return false;
	}
	void find(const QString &words) { m_find->setText(words); }
	bool send()
	{
		const QVector<fzn_send_place> to = chosen();

		if (m_going || to.isEmpty() || !m_send)
			return false;
		sending(true);
		m_send(to);
		return true;
	}

	/* WHAT IS ON SCREEN. */
	QStringList rows() const
	{
		QStringList out;

		for (int i = 0; i < m_list->count(); i++)
			if (!m_list->item(i)->isHidden())
				out << m_list->item(i)->text();
		return out;
	}
	QVector<fzn_send_place> chosen() const
	{
		QVector<fzn_send_place> out;

		for (int i = 0; i < m_list->count(); i++)
			if (m_list->item(i)->checkState() == Qt::Checked)
				out << m_places[i];
		return out;
	}
	QString said() const { return m_said->text(); }
	QString to() const { return m_to->text(); }
	QString button() const { return m_go->text(); }
	bool may_send() const { return m_go->isEnabled(); }
	void set_least_height(int px)
	{
		for (QWidget *w : { (QWidget *)m_go, (QWidget *)m_cancel, (QWidget *)m_find })
			w->setMinimumHeight(px);
		m_row_px = px;
		for (int i = 0; i < m_list->count(); i++)
			size(m_list->item(i));
	}

      protected:
	void keyPressEvent(QKeyEvent *event) override
	{
		if (event->key() == Qt::Key_Escape || event->key() == Qt::Key_Back) {
			close_it();
			return;
		}
		QWidget::keyPressEvent(event);
	}

      private:
	static constexpr int SHOWN = Qt::UserRole, FEW = 7;

	void size(QListWidgetItem *item) const { item->setSizeHint(m_row_px ? QSize(0, m_row_px) : QSize()); }
	/* ITS BOX, and said to a screen reader, which is not told of one that is not pressed
	 * itself. */
	void put(QListWidgetItem *item, bool on)
	{
		const QString shown = item->data(SHOWN).toString();

		item->setCheckState(on ? Qt::Checked : Qt::Unchecked);
		item->setData(Qt::AccessibleTextRole, on ? tr("%1, chosen").arg(fzn_own_way(shown)) : shown);
		size(item);
	}
	void tick(QListWidgetItem *item)
	{
		if (!item || m_going)
			return;
		const bool on = item->checkState() != Qt::Checked;

		put(item, on);
		say_to();
		qtkit_announce(m_list, on ? tr("%1, chosen").arg(fzn_own_way(item->data(SHOWN).toString()))
		                          : tr("%1, no longer chosen").arg(fzn_own_way(item->data(SHOWN).toString())));
	}
	/* WHOM IT GOES TO, by name: one ticked and then looked past is still among them. */
	void say_to()
	{
		QStringList names;

		for (int i = 0; i < m_list->count(); i++)
			if (m_list->item(i)->checkState() == Qt::Checked)
				names << m_list->item(i)->data(SHOWN).toString();
		m_to->setText(names.isEmpty() ? tr("Nobody is chosen yet.")
		              : names.size() > FEW
		                      ? tr("To %1 and %n more.", nullptr, (int)names.size() - FEW).arg(QStringList(names.mid(0, FEW)).join(QLatin1String(", ")))
		                      : tr("To %1.").arg(QLocale().createSeparatedList(fzn_own_ways(names))));
		m_go->setText(names.size() > 1 ? tr("Send on to %n", nullptr, (int)names.size()) : tr("Send on"));
		m_go->setEnabled(!m_going && !names.isEmpty());
	}
	/* EVERY WORD LOOKED FOR, anywhere in the name. */
	void look()
	{
		const QStringList words = m_find->text().simplified().split(QLatin1Char(' '), Qt::SkipEmptyParts);

		for (int i = 0; i < m_list->count(); i++) {
			bool all = true;

			for (const QString &w : words)
				all = all && m_list->item(i)->data(SHOWN).toString().contains(w, Qt::CaseInsensitive);
			m_list->item(i)->setHidden(!all);
		}
	}

	std::function<void(bool)> m_open;
	std::function<void(const QVector<fzn_send_place> &)> m_send;
	QVector<fzn_send_place> m_places;
	QLabel *m_said, *m_to;
	QLineEdit *m_find;
	QListWidget *m_list;
	QPushButton *m_go, *m_cancel;
	int m_row_px = 0;
	bool m_going = false;
};

#endif /* FZN_GUI_SEND_ON_H */
