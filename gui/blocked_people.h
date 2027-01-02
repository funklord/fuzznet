/*
 * gui/blocked_people.h -- the people this user has blocked, sec 2293: who they are, for a view
 * that would show their words, and the list of them, where each is let ask again.
 *
 * Somebody blocked is no contact, so a group's listing names them by their key's first eight
 * bytes in hex, which is what `hides` is asked with.
 *
 * Header-only, with no Q_OBJECT, so a host needs no moc for it.
 */
#ifndef FZN_GUI_BLOCKED_PEOPLE_H
#define FZN_GUI_BLOCKED_PEOPLE_H

#include "ask_aside.h"
#include "compact.h"
#include "count_words.h"
#include "plain_label.h"
#include "rpc_ask.h"
#include "own_way.h"
#include <qtkit/qtkit_list.h>

extern "C" {
#include "../local/rpc.h"
}

#include <QByteArray>
#include <QHBoxLayout>
#include <QLabel>
#include <QListWidget>
#include <QObject>
#include <QPushButton>
#include <QSet>
#include <QVBoxLayout>
#include <QVector>
#include <QWidget>

#include <functional>
#include <stdlib.h>
#include <utility>

class fzn_blocked_people {
      public:
	struct one {
		QByteArray key;
		QString name; /* what they were called, empty for nothing */
	};

	/* READ of `rpc`: false, and as it was, where the node did not say. */
	bool read(fzn_gui_rpc *rpc)
	{
		fzn_rpc_blocked_t *rows = nullptr;
		size_t n = 0;

		if (fzn_rpc_blocked_list(&rpc->c, &rows, &n) != FZN_RPC_OK)
			return false;
		m_rows.clear();
		m_writers.clear();
		for (size_t i = 0; i < n; i++) {
			const QByteArray key((const char *)rows[i].key, (int)sizeof rows[i].key);

			m_rows << one{ key, QString::fromUtf8(rows[i].name) };
			m_writers << key.left(8).toHex();
		}
		free(rows);
		return true;
	}
	const QVector<one> &rows() const { return m_rows; }
	bool holds(const QByteArray &key) const { return m_writers.contains(key.left(8).toHex()); }
	/* WHETHER A LINE of whom a group's listing calls `sender` is hidden. */
	bool hides(const char *sender, size_t len) const
	{
		return len == 16u && !m_writers.isEmpty() && m_writers.contains(QByteArray(sender, (int)len));
	}
	/* WHAT STANDS IN ITS PLACE, alone or after whose conversation it is. */
	static QString said(bool alone)
	{
		return alone ? QObject::tr("A line of somebody you blocked") : QObject::tr("a line of somebody you blocked");
	}
	/* WHAT THEY WERE CALLED whom a group's listing calls `sender`, or that itself. */
	QString called(const QByteArray &sender) const
	{
		for (const one &p : m_rows)
			if (p.key.left(8).toHex() == sender && !p.name.isEmpty())
				return p.name;
		return QString::fromUtf8(sender);
	}
	/* WHAT BLOCKING `who`, or letting them be, came to: `why` it did not, or empty. */
	static QString done(bool on, const QString &who, const QString &why)
	{
		return !why.isEmpty() ? (on ? QObject::tr("%1 was not blocked: %2") : QObject::tr("%1 is blocked still: %2")).arg(fzn_own_way(who), why)
		       : on           ? QObject::tr("%1 is blocked, on all your devices. They are not told.").arg(fzn_own_way(who))
		                      : QObject::tr("%1 is blocked no more, and may ask to be a contact.").arg(fzn_own_way(who));
	}

      private:
	QVector<one> m_rows;
	QSet<QByteArray> m_writers;
};

/* THE LIST OF THEM, gone where there are none; or not LISTED, for a view that blocks one
 * person at a time. */
class fzn_blocked_list : public QWidget {
      public:
	fzn_blocked_list(fzn_notebook_view_ask_t ask, void *ask_ctx, QWidget *parent = nullptr, bool listed = true)
	    : QWidget(parent), m_aside(new fzn_ask_aside(this, ask, ask_ctx)), m_listed(listed)
	{
		auto *col = new QVBoxLayout(this);
		auto *row = new QHBoxLayout;

		m_head = fzn_plain_label(this);
		m_head->setWordWrap(true);
		m_list = new QListWidget(this);
		fzn_rows_own_way(m_list);
		m_list->setAccessibleName(tr("People you blocked"));
		m_list->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
		m_let = new QPushButton(tr("Unblock"), this);
		m_let->setToolTip(tr("They may ask to be a contact again, and their lines are shown"));
		fzn_no_margins(col);
		col->addWidget(m_head);
		col->addWidget(m_list);
		row->addWidget(m_let);
		row->addStretch(1);
		col->addLayout(row);
		m_let->setEnabled(false);
		hide();
		connect(m_list, &QListWidget::currentRowChanged, [this](int at) { m_let->setEnabled(at >= 0); });
		connect(m_let, &QPushButton::clicked, [this]() { (void)unblock(m_list->currentRow()); });
	}
	~fzn_blocked_list() override { delete m_aside; }

	void ask_from_threads(bool safe) { m_aside->ask_from_threads(safe); }
	/* EVERY ASK OF IT POINTED as the host's others are (fzn_faces::point). */
	void point(std::function<std::function<void(fzn_gui_rpc *)>()> point) { m_point = std::move(point); }
	/* SOMEBODY LET ASK AGAIN, or why not. */
	void on_said(std::function<void(const QString &)> said) { m_said = std::move(said); }
	void on_changed(std::function<void()> changed) { m_changed = std::move(changed); }
	void on_read(std::function<void()> read) { m_read = std::move(read); }
	bool busy() const { return m_aside->busy(); }

	/* LOOKED FOR beside the window; a node of before says nothing, and there is no list. */
	void refresh()
	{
		const auto pointed = pointing();

		(void)m_aside->start([this, pointed](fzn_gui_rpc *rpc) -> std::function<void()> {
			fzn_blocked_people got;

			pointed(rpc);
			if (!got.read(rpc))
				return nullptr;
			return [this, got]() { show_them(got); };
		});
	}
	const fzn_blocked_people &people() const { return m_people; }
	QStringList shown() const
	{
		QStringList out;

		for (int i = 0; i < m_list->count(); i++)
			out << m_list->item(i)->text();
		return out;
	}

	/* `key` BLOCKED, or no more; `who` what the words call them. */
	bool set(const QByteArray &key, bool on, const QString &who)
	{
		const auto pointed = pointing();

		if (key.size() != 32)
			return false;
		const bool begun = m_aside->start([this, key, on, who, pointed](fzn_gui_rpc *rpc) -> std::function<void()> {
			QString why;
			fzn_blocked_people got;

			pointed(rpc);
			if (fzn_rpc_block(&rpc->c, (const uint8_t *)key.constData(), on ? 1 : 0) != FZN_RPC_OK)
				why = QString::fromUtf8(fzn_gui_rpc_silent(rpc));
			const bool read = got.read(rpc);
			return [this, on, who, why, got, read]() {
				if (read)
					show_them(got);
				if (why.isEmpty() && m_changed)
					m_changed();
				say(fzn_blocked_people::done(on, who, why));
			};
		});
		if (!begun)
			say(tr("One thing is still on its way: try again in a moment."));
		return begun;
	}
	bool unblock(int row)
	{
		if (row < 0 || row >= m_people.rows().size())
			return false;
		return set(m_people.rows().at(row).key, false, called(m_people.rows().at(row)));
	}

      private:
	static QString called(const fzn_blocked_people::one &p)
	{
		return p.name.isEmpty() ? QString::fromLatin1(p.key.left(8).toHex()) : p.name;
	}
	std::function<void(fzn_gui_rpc *)> pointing() const
	{
		return m_point ? m_point() : std::function<void(fzn_gui_rpc *)>([](fzn_gui_rpc *) {});
	}
	void say(const QString &line)
	{
		if (m_said)
			m_said(line);
	}
	void show_them(const fzn_blocked_people &got)
	{
		const QByteArray at = m_list->currentRow() >= 0 ? m_people.rows().at(m_list->currentRow()).key : QByteArray();

		m_people = got;
		m_list->clear();
		for (const fzn_blocked_people::one &p : m_people.rows()) {
			m_list->addItem(called(p));
			if (p.key == at)
				m_list->setCurrentRow(m_list->count() - 1);
		}
		m_head->setText(tr("You have blocked %1:").arg(fzn_count_words(m_list->count(), "person", "people")));
		m_let->setEnabled(m_list->currentRow() >= 0);
		/* A FEW ROWS, and the list's own bar past them. */
		const int one_high = m_list->count() ? m_list->sizeHintForRow(0) : 0;
		m_list->setFixedHeight(one_high * qMin(m_list->count(), 4) + 2 * m_list->frameWidth() + 2); /* qtty-allow: measured from its rows, in whatever unit they are */
		setVisible(m_listed && m_list->count() > 0);
		if (m_read)
			m_read();
	}

	fzn_ask_aside *m_aside;
	const bool m_listed;
	fzn_blocked_people m_people;
	QLabel *m_head;
	QListWidget *m_list;
	QPushButton *m_let;
	std::function<std::function<void(fzn_gui_rpc *)>()> m_point;
	std::function<void(const QString &)> m_said;
	std::function<void()> m_changed, m_read;
};

#endif
