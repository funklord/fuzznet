/*
 * gui/line_people.h -- who has read a line, and who reacted to it, sec 2157.
 *
 * In the lines' place, as what was found is (find_lines.h), opened from a line's
 * menu and never a window of its own: a row for each who has read it, with by
 * when where that is known, one for how many nothing is known of, and a row for
 * each reaction with who gave it and when. Nobody is said NOT to have read a
 * line: telling is each person's choice, and silence is only that.
 *
 * Header-only, with no Q_OBJECT, so a host needs no moc for it.
 */
#ifndef FZN_GUI_LINE_PEOPLE_H
#define FZN_GUI_LINE_PEOPLE_H

#include "plain_label.h"
#include "own_way.h"
#include <qtkit/qtkit_announce.h>
#include <qtkit/qtkit_sheet.h>

extern "C" {
#include "../local/rpc.h"
}

#include <QHBoxLayout>
#include <QKeyEvent>
#include <QLabel>
#include <QListWidget>
#include <QPushButton>
#include <QStringList>
#include <QVBoxLayout>
#include <QWidget>

#include <functional>
#include <utility>

class fzn_line_people : public QWidget {
      public:
	explicit fzn_line_people(QWidget *parent = nullptr) : QWidget(parent)
	{
		m_said = fzn_plain_label(this);
		m_said->setWordWrap(true);
		m_close = new QPushButton(tr("Close"), this);
		m_close->setAccessibleName(tr("Close who has read the line"));
		m_list = new QListWidget(this);
		m_list->setAccessibleName(tr("Who has read it and who reacted"));
		m_list->setWordWrap(true);
		m_list->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
		auto *col = new QVBoxLayout(this);
		auto *top = new QHBoxLayout;
		fzn_no_margins(col);
		top->addWidget(m_said, 1);
		top->addWidget(m_close, 0, Qt::AlignTop);
		col->addLayout(top);
		col->addWidget(m_list, 1);
		connect(m_close, &QPushButton::clicked, [this]() { close_it(); });
		hide();
	}

	/* THE HOST VIEW'S LINES give way while this is open. */
	void on_open(std::function<void(bool on)> open) { m_open = std::move(open); }

	/* `line` THE WORDS OF IT; `when` a time as the conversation says one. */
	void open(const QString &line, const fzn_rpc_line_people_t &p, const std::function<QString(uint64_t)> &when)
	{
		m_list->clear();
		for (size_t i = 0; i < p.reader_count; i++) {
			const fzn_rpc_line_reader_t &r = p.readers[i];
			const QString name = QString::fromUtf8(r.name, (int)r.name_len);

			m_list->addItem(r.by ? tr("%1 has read it, by %2").arg(fzn_own_way(name), when(r.by)) : tr("%1 has read it").arg(fzn_own_way(name)));
		}
		if (p.outgoing && !p.silent_known)
			m_list->addItem(tr("Who else it went to could not be read."));
		else if (p.silent)
			m_list->addItem(tr("%n other(s): not known, since each chooses whether to tell when they have read", nullptr,
			                   (int)p.silent));
		for (size_t i = 0; i < p.reaction_count; i++) {
			const fzn_rpc_line_reaction_t &r = p.reactions[i];

			m_list->addItem(tr("%1 from %2, %3")
			                        .arg(shown(r.reaction, r.reaction_len),
			                             r.self ? tr("you") : QString::fromUtf8(r.name, (int)r.name_len), when(r.at)));
		}
		if (!m_list->count())
			m_list->addItem(tr("Nobody."));
		m_list->setCurrentRow(0);
		m_said->setText(tr("About \"%1\"").arg(fzn_own_way(line)));
		show();
		if (m_open)
			m_open(true);
		m_list->setFocus();
		qtkit_announce(m_list, rows().join(QStringLiteral(". ")));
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
	QStringList rows() const
	{
		QStringList out;
		for (int i = 0; i < m_list->count(); i++)
			out << m_list->item(i)->text();
		return out;
	}
	void set_least_height(int px) { m_close->setMinimumHeight(px); }

      protected:
	/* ESCAPE, AND A PHONE'S BACK, CLOSE IT, as they close the search. */
	void keyPressEvent(QKeyEvent *event) override
	{
		if (event->key() == Qt::Key_Escape || event->key() == Qt::Key_Back) {
			close_it();
			return;
		}
		QWidget::keyPressEvent(event);
	}

      private:
	/* A REACTION IS ANOTHER'S WORDS: no control of it drawn. */
	static QString shown(const char *text, size_t len)
	{
		char out[4u * 65u + 1u];

		fzn_rpc_tty_escape(text, len, out, sizeof out);
		return QString::fromUtf8(out);
	}

	std::function<void(bool)> m_open;
	QLabel *m_said;
	QPushButton *m_close;
	QListWidget *m_list;
};

#endif /* FZN_GUI_LINE_PEOPLE_H */
