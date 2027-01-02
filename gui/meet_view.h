/*
 * gui/meet_view.h -- one contact introduced to another, sec 2284: what the line says, the page
 * where somebody is chosen to be introduced, and the one where who was introduced is asked to
 * be a contact, or whoever wrote a line in a group (sec 2336).
 *
 * Both pages stand in the lines' place, as a poll's do (poll_view.h), and are never a window of
 * their own.
 *
 * Header-only, with no Q_OBJECT, so a host needs no moc for it.
 */
#ifndef FZN_GUI_MEET_VIEW_H
#define FZN_GUI_MEET_VIEW_H

#include "compact.h"
#include "plain_label.h"
#include "poll_words.h"
#include "type_here.h"
#include "own_way.h"
#include <qtkit/qtkit_announce.h>
#include <qtkit/qtkit_flow_layout.h>
#include <qtkit/qtkit_sheet.h>

extern "C" {
#include "../local/rpc.h"
#include "../messages/reply.h"
}

#include <QByteArray>
#include <QHBoxLayout>
#include <QKeyEvent>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QPair>
#include <QPushButton>
#include <QScrollArea>
#include <QVBoxLayout>
#include <QVector>
#include <QWidget>

#include <functional>
#include <utility>

/* WHO A LINE INTRODUCES, their key in `*key`; empty for any other line. The name is the
 * writer's for them, so in caret form. */
inline QString fzn_person_introduced(const char *text, size_t len, QByteArray *key = nullptr)
{
	uint8_t root[32];
	const char *name = nullptr;
	size_t n = 0;

	if (!fzn_message_person_parse(text, len, root, &name, &n))
		return QString();
	if (key)
		*key = QByteArray((const char *)root, (int)sizeof root);
	return fzn_poll_words(name, n);
}

/* ITS LINE, in the conversation it is said in. */
inline bool fzn_person_said(const char *text, size_t len, bool mine, QString *out)
{
	const QString who = fzn_person_introduced(text, len);

	if (who.isEmpty())
		return false;
	*out = mine ? QObject::tr("You introduced %1.").arg(fzn_own_way(who)) : QObject::tr("Introduces %1.").arg(fzn_own_way(who));
	return true;
}

/* AND IN A LIST, after whoever wrote it. */
inline bool fzn_person_done(const char *text, size_t len, QString *out)
{
	const QString who = fzn_person_introduced(text, len);

	if (who.isEmpty())
		return false;
	*out = QObject::tr("introduced %1").arg(fzn_own_way(who));
	return true;
}

/* SOMEBODY CHOSEN among this user's other contacts. */
class fzn_meet_pick : public QWidget {
      public:
	explicit fzn_meet_pick(QWidget *parent = nullptr) : QWidget(parent)
	{
		auto *col = new QVBoxLayout(this);
		auto *row = new qtkit_flow_layout(nullptr, -1, -1, -1);

		fzn_no_margins(col);
		m_said = fzn_plain_label(this);
		m_said->setWordWrap(true);
		m_list = new QListWidget(this);
		fzn_rows_own_way(m_list);
		m_list->setAccessibleName(tr("Your other contacts"));
		m_list->setWordWrap(true);
		m_list->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
		m_go = new QPushButton(tr("Introduce"), this);
		m_cancel = new QPushButton(tr("Cancel"), this);
		m_cancel->setAccessibleName(tr("Introduce nobody"));
		row->addWidget(m_go);
		row->addWidget(m_cancel);
		col->addWidget(m_said);
		col->addWidget(m_list, 1);
		col->addLayout(row);
		/* CHOSEN, and not the one the focus alone came to, who would be told of at one press. */
		connect(m_list, &QListWidget::itemSelectionChanged, [this]() { m_go->setEnabled(!m_list->selectedItems().isEmpty()); });
		connect(m_go, &QPushButton::clicked, [this]() { (void)introduce(); });
		connect(m_cancel, &QPushButton::clicked, [this]() { close_it(); });
		hide();
	}

	void on_open(std::function<void(bool on)> open) { m_open = std::move(open); }
	/* THE LINE THAT SAYS WHO THEY ARE, sent: true where it was. */
	void on_introduce(std::function<bool(const QByteArray &text)> send) { m_send = std::move(send); }
	/* `others` by name and key, to be introduced to `to`. */
	void open(const QString &to, const QVector<QPair<QString, QByteArray>> &others)
	{
		m_list->clear();
		for (const auto &one : others) {
			auto *item = new QListWidgetItem(one.first, m_list);

			item->setData(Qt::UserRole, one.second);
		}
		m_said->setText(others.isEmpty() ? tr("You have no other contact to introduce to %1.").arg(fzn_own_way(to))
		                                 : tr("Who shall %1 be told of? %1 can then ask them to be a contact, through you, and "
		                                      "they decide. Your name for them is sent, and nothing of where they are.")
		                                           .arg(fzn_own_way(to)));
		m_go->setEnabled(false);
		m_list->setVisible(!others.isEmpty());
		m_go->setVisible(!others.isEmpty());
		show();
		if (m_open)
			m_open(true);
		if (others.isEmpty())
			m_cancel->setFocus();
		else
			m_list->setFocus();
		qtkit_announce(m_list, m_said->text());
	}
	bool opened() const { return !isHidden(); }
	void close_it()
	{
		if (isHidden())
			return;
		hide();
		m_list->clear();
		if (m_open)
			m_open(false);
	}
	bool introduce()
	{
		const QListWidgetItem *item = m_list->selectedItems().value(0);
		const QByteArray key = item ? item->data(Qt::UserRole).toByteArray() : QByteArray();
		const QByteArray name = item ? item->text().toUtf8() : QByteArray();
		char text[FZN_MESSAGE_TEXT_MAX + 1u];
		const size_t n = key.size() == 32 ? fzn_message_person_write((const uint8_t *)key.constData(), name.constData(),
		                                                              (size_t)name.size(), text, sizeof text)
		                                  : 0u;

		if (!n || !m_send || !m_send(QByteArray(text, (int)n)))
			return false;
		close_it();
		return true;
	}
	QStringList rows() const
	{
		QStringList out;
		for (int i = 0; i < m_list->count(); i++)
			out << m_list->item(i)->text();
		return out;
	}
	void choose(int row) { m_list->setCurrentRow(row); }
	QString said() const { return m_said->text(); }
	bool may_introduce() const { return !m_go->isHidden() && m_go->isEnabled(); }
	void set_least_height(int px)
	{
		for (QPushButton *b : { m_go, m_cancel })
			b->setMinimumHeight(px);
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
	std::function<void(bool)> m_open;
	std::function<bool(const QByteArray &)> m_send;
	QLabel *m_said;
	QListWidget *m_list;
	QPushButton *m_go, *m_cancel;
};

/* SOMEBODY INTRODUCED, asked to be a contact: what this user calls them, and by what name they
 * are to read who asks. */
class fzn_meet_ask : public QWidget {
      public:
	explicit fzn_meet_ask(QWidget *parent = nullptr) : QWidget(parent)
	{
		auto *col = new QVBoxLayout(this);
		auto *row = new qtkit_flow_layout(nullptr, -1, -1, -1);

		fzn_no_margins(col);
		auto *scroll = new QScrollArea(this);
		scroll->setWidgetResizable(true);
		scroll->setFrameShape(QFrame::NoFrame);
		scroll->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
		auto *page = new QWidget(scroll);
		auto *fields = new QVBoxLayout(page);
		fzn_no_margins(fields);
		m_who = fzn_plain_label(page);
		m_who->setWordWrap(true);
		m_name = field(page, fields, tr("What you call them"));
		m_self = field(page, fields, tr("Your name, as they will read it"));
		fields->addStretch(1);
		scroll->setWidget(page);
		fields->insertWidget(0, m_who);
		m_said = fzn_plain_label(this);
		m_said->setWordWrap(true);
		m_said->hide();
		m_ask = new QPushButton(tr("Ask"), this);
		m_ask->setAccessibleName(tr("Ask them to be a contact"));
		m_cancel = new QPushButton(tr("Cancel"), this);
		m_cancel->setAccessibleName(tr("Ask nobody"));
		row->addWidget(m_ask);
		row->addWidget(m_cancel);
		col->addWidget(scroll, 1);
		col->addWidget(m_said);
		col->addLayout(row);
		connect(m_name, &QLineEdit::returnPressed, [this]() { fzn_type_here(m_self); });
		connect(m_self, &QLineEdit::returnPressed, [this]() { (void)ask(); });
		connect(m_ask, &QPushButton::clicked, [this]() { (void)ask(); });
		connect(m_cancel, &QPushButton::clicked, [this]() { close_it(); });
		hide();
	}

	void on_open(std::function<void(bool on)> open) { m_open = std::move(open); }
	/* ASKED, by the line's id, which is empty for a member of the group: empty where it was, or
	 * why it was not. */
	void on_ask(std::function<QString(const QByteArray &line, const QByteArray &who, const QString &name, const QString &self)> ask)
	{
		m_send = std::move(ask);
	}
	/* `name` what `by` calls them, `self` what this user calls itself, which may be empty. */
	void open(const QByteArray &line, const QByteArray &who, const QString &by, const QString &name, const QString &self)
	{
		m_line = line;
		m_key = who;
		m_who->setText(tr("%1 introduces %2. Your request goes to them by %1's devices, and says that %1 introduced you. They "
		                  "decide, and you hear nothing until they let you in.")
		                       .arg(fzn_own_way(by), fzn_own_way(name)));
		m_name->setText(name);
		if (m_self->text().isEmpty())
			m_self->setText(self);
		m_said->hide();
		show();
		if (m_open)
			m_open(true);
		fzn_type_here(m_self->text().isEmpty() ? m_self : m_name);
		qtkit_announce(m_name, m_who->text());
	}
	/* `said`, who wrote in `group` and is no contact, by what they call themselves, or by nothing
	 * where they said none: asked as one of it, with no line to say who they are. */
	void open_member(const QByteArray &who, const QString &group, const QString &said, const QString &called, const QString &self)
	{
		m_line.clear();
		m_key = who;
		m_who->setText(tr("%1 is in %2 with you. Your request goes to their devices, and says which groups you are both in. They "
		                  "decide, and you hear nothing until they let you in.")
		                       .arg(said, fzn_own_way(group)));
		m_name->setText(called);
		if (m_self->text().isEmpty())
			m_self->setText(self);
		m_said->hide();
		show();
		if (m_open)
			m_open(true);
		fzn_type_here(m_self->text().isEmpty() && !called.isEmpty() ? m_self : m_name);
		qtkit_announce(m_name, m_who->text());
	}
	bool opened() const { return !isHidden(); }
	void close_it()
	{
		if (isHidden())
			return;
		hide();
		if (m_open)
			m_open(false);
	}
	bool ask()
	{
		const QString name = m_name->text().trimmed(), self = m_self->text().trimmed();

		if (name.isEmpty())
			return refuse(m_name, tr("Say what you call them."));
		/* NO NAME GIVEN, they would read a key and not know who asks. */
		if (self.isEmpty())
			return refuse(m_self, tr("Give your own name too: it is how they know who asks."));
		const QString why = m_send ? m_send(m_line, m_key, name, self) : QString();
		if (!why.isEmpty())
			return refuse(nullptr, tr("%1 was not asked: %2").arg(fzn_own_way(name), why));
		close_it();
		return true;
	}
	void set_name(const QString &name) { m_name->setText(name); }
	void set_self(const QString &self) { m_self->setText(self); }
	QString name() const { return m_name->text(); }
	QString self() const { return m_self->text(); }
	QString who() const { return m_who->text(); }
	QString said() const { return m_said->isHidden() ? QString() : m_said->text(); }
	void set_least_height(int px)
	{
		for (QWidget *w : { (QWidget *)m_ask, (QWidget *)m_cancel, (QWidget *)m_name, (QWidget *)m_self })
			w->setMinimumHeight(px);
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
	static QLineEdit *field(QWidget *page, QVBoxLayout *into, const QString &what)
	{
		auto *said = fzn_plain_label(page);
		auto *e = new QLineEdit(page);

		said->setText(what);
		said->setBuddy(e);
		e->setAccessibleName(what);
		e->setMaxLength(FZN_RPC_PEER_NAME_MAX);
		into->addWidget(said);
		into->addWidget(e);
		return e;
	}
	bool refuse(QLineEdit *at, const QString &why)
	{
		m_said->setText(why);
		m_said->show();
		qtkit_announce(m_said, why);
		if (at)
			fzn_type_here(at);
		return false;
	}

	std::function<void(bool)> m_open;
	std::function<QString(const QByteArray &, const QByteArray &, const QString &, const QString &)> m_send;
	QLabel *m_who, *m_said;
	QLineEdit *m_name, *m_self;
	QPushButton *m_ask, *m_cancel;
	QByteArray m_line, m_key;
};

#endif /* FZN_GUI_MEET_VIEW_H */
