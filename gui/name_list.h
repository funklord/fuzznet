/*
 * WHOM AN `@` MAY NAME, sec 2156: the group's members offered as one is typed,
 * in rows just above the line being written, never a window of its own. What is
 * typed after the `@` narrows them, by the start of any of a name's words; the
 * arrows choose, Return or Tab or a tap takes one, Escape puts them away and
 * leaves what is typed. Nothing is lost by passing them over: a name typed whole
 * is found as the line is sent.
 *
 * Two members of one name are told apart by their keys' first digits, and the
 * one taken is kept in `chosen`, which the send reads.
 *
 * NO Q_OBJECT AND THEREFORE NO moc.
 */
#ifndef FZN_GUI_NAME_LIST_H
#define FZN_GUI_NAME_LIST_H

#include "own_way.h"

extern "C" {
#include "type_here.h"
#include "../local/rpc.h"
}

#include <qtkit/qtkit_field.h>

#include <QByteArray>
#include <QKeyEvent>
#include <QList>
#include <QListWidget>
#include <QObject>
#include <QTextCursor>
#include <QVector>

#include <functional>

/* The most rows shown before they scroll. */
#define FZN_NAME_LIST_ROWS 5
/* The most typed after an `@` that is looked for as a name. */
#define FZN_NAME_LIST_TYPED 64

class fzn_name_list : public QListWidget {
      public:
	fzn_name_list(QWidget *parent, qtkit_line_box *box) : QListWidget(parent), m_box(box)
	{
		setAccessibleName(QObject::tr("Members to name"));
		setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
		setTextElideMode(Qt::ElideMiddle);
		/* THE LINE KEEPS THE FOCUS, and a phone its keyboard. */
		setFocusPolicy(Qt::NoFocus);
		fzn_rows_own_way(this);
		hide();
		box->installEventFilter(this);
		connect(this, &QListWidget::itemClicked, [this](QListWidgetItem *item) { (void)take(row(item)); });
	}

	/* THE PEOPLE, asked for as the first `@` is typed: none where the
	 * conversation is not a group's. */
	void on_people(std::function<const QVector<fzn_rpc_person_t> &()> people) { m_people = std::move(people); }
	/* A FINGER'S ROWS, `least` px each at the least. */
	void set_least_height(int least) { m_least = least; }
	/* AWAY, and nothing chosen: the line sent, or another conversation open. */
	void done()
	{
		m_chosen.clear();
		m_passed = -1;
		put_away();
	}
	const QList<QByteArray> &chosen() const { return m_chosen; }

	/* THE LINE EDITED: the members its `@` may name shown, or none. */
	void look()
	{
		QString typed;
		const int at = asked(&typed);

		if (at != m_passed)
			m_passed = -1;
		if (at < 0 || m_passed >= 0 || !m_people) {
			put_away();
			return;
		}
		const QVector<fzn_rpc_person_t> &people = m_people();
		int whole = -1, found = 0;

		clear();
		for (const fzn_rpc_person_t &p : people) {
			const QString name = QString::fromUtf8(p.name, (int)p.name_len);

			if (p.self || !p.member || !begins(name, typed))
				continue;
			found++;
			auto *item = new QListWidgetItem(same_named(people, p) ? QStringLiteral("%1 (%2)").arg(fzn_own_way(name), digits(p)) : name, this);
			item->setData(Qt::UserRole, QByteArray((const char *)p.key, (int)sizeof p.key));
			item->setData(Qt::UserRole + 1, name);
			if (m_least)
				item->setSizeHint(QSize(0, m_least));
			if (!name.compare(typed, Qt::CaseInsensitive))
				whole = count() - 1;
		}
		/* THE NAME TYPED WHOLE, and no other it could still become: done. */
		if (!found || (found == 1 && whole == 0)) {
			put_away();
			return;
		}
		setCurrentRow(whole >= 0 ? whole : 0);
		const int each = qMax(1, sizeHintForRow(0));
		setFixedHeight(qMin(found, FZN_NAME_LIST_ROWS) * each + 2 * frameWidth()); /* qtty-allow: measured from its rows, in whatever unit they are */
		show();
	}

	/* ROW `i` TAKEN: its name written for what was typed, and a space. */
	bool take(int i)
	{
		QListWidgetItem *item = i >= 0 ? this->item(i) : nullptr;
		QString typed;
		const int at = asked(&typed);

		if (!item || at < 0)
			return false;
		const QString name = item->data(Qt::UserRole + 1).toString();
		QTextCursor c = m_box->textCursor();

		m_chosen << item->data(Qt::UserRole).toByteArray();
		put_away();
		c.setPosition(at + 1);
		c.setPosition(at + 1 + (int)typed.size(), QTextCursor::KeepAnchor);
		c.insertText(name + QLatin1Char(' '));
		m_box->setTextCursor(c);
		fzn_type_here(m_box);
		put_away();
		return true;
	}

	bool eventFilter(QObject *o, QEvent *e) override
	{
		if (o != m_box || isHidden() || (e->type() != QEvent::KeyPress && e->type() != QEvent::ShortcutOverride))
			return QListWidget::eventFilter(o, e);
		auto *k = static_cast<QKeyEvent *>(e);
		const bool press = e->type() == QEvent::KeyPress;

		switch (k->key()) {
		case Qt::Key_Escape:
			/* THIS ONE PASSED OVER until another `@` is typed. Kept from the
			 * window, whose Escape goes back. */
			if (press) {
				QString typed;
				m_passed = asked(&typed);
				put_away();
			}
			break;
		case Qt::Key_Up:
		case Qt::Key_Down:
			if (press)
				setCurrentRow((currentRow() + (k->key() == Qt::Key_Down ? 1 : count() - 1)) % count());
			break;
		case Qt::Key_Return:
		case Qt::Key_Enter:
		case Qt::Key_Tab:
			if (k->modifiers() & Qt::ShiftModifier)
				return false;
			if (press)
				(void)take(currentRow());
			break;
		default:
			return false;
		}
		k->accept();
		return true;
	}

      private:
	void put_away()
	{
		clear();
		hide();
	}
	/* WHERE THE `@` BEING TYPED STANDS, with what is typed after it to the
	 * cursor; -1 for none. */
	int asked(QString *typed) const
	{
		const QTextCursor c = m_box->textCursor();
		const QString all = m_box->text().left(c.position());
		const int at = (int)all.lastIndexOf(QLatin1Char('@'));

		typed->clear();
		if (c.hasSelection() || at < 0 || all.size() - at > FZN_NAME_LIST_TYPED + 1
		    || (at && (all.at(at - 1).isLetterOrNumber() || all.at(at - 1) == QLatin1Char('@') || all.at(at - 1) == QLatin1Char('_'))))
			return -1;
		*typed = all.mid(at + 1);
		return typed->contains(QLatin1Char('\n')) ? -1 : at;
	}
	/* BY THE START OF ANY WORD of the name, whatever its case. */
	static bool begins(const QString &name, const QString &typed)
	{
		for (int i = 0; i < name.size(); i++)
			if ((i == 0 || !name.at(i - 1).isLetterOrNumber())
			    && name.mid(i, typed.size()).compare(typed, Qt::CaseInsensitive) == 0)
				return true;
		return false;
	}
	static bool same_named(const QVector<fzn_rpc_person_t> &people, const fzn_rpc_person_t &p)
	{
		for (const fzn_rpc_person_t &q : people)
			if (&q != &p && q.member && !q.self && q.name_len == p.name_len && !memcmp(q.name, p.name, p.name_len))
				return true;
		return false;
	}
	static QString digits(const fzn_rpc_person_t &p)
	{
		return QString::fromLatin1(QByteArray((const char *)p.key, 4).toHex());
	}

	qtkit_line_box *m_box;
	std::function<const QVector<fzn_rpc_person_t> &()> m_people;
	QList<QByteArray> m_chosen;
	int m_least = 0, m_passed = -1;
};

#endif
