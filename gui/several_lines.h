/*
 * gui/several_lines.h -- the bar under a conversation while several of its lines are chosen
 * at once, sec 2274: how many, and what is done with all of them.
 *
 * The choosing is a mode, begun by "Choose several" in a line's menu, as phones' messengers
 * have it: a tap would otherwise open a picture or play a message. Every line then has a
 * box to tick. Done, Escape or a phone's Back ends it.
 *
 * Header-only, with no Q_OBJECT.
 */
#ifndef FZN_GUI_SEVERAL_LINES_H
#define FZN_GUI_SEVERAL_LINES_H

#include "plain_label.h"

#include <qtkit/qtkit_announce.h>
#include <qtkit/qtkit_flow_layout.h>

#include <QLabel>
#include <QPushButton>
#include <QShortcut>
#include <QWidget>

#include <functional>

class fzn_several_bar : public QWidget {
      public:
	explicit fzn_several_bar(QWidget *of) : QWidget(of)
	{
		auto *row = new qtkit_flow_layout(this, -1, -1, -1);

		row->setContentsMargins(0, 0, 0, 0); /* qtty-allow: none at all, in pixels or cells */
		m_said = fzn_plain_label(this);
		qtkit_announce_changes(m_said);
		m_copy = new QPushButton(tr("Copy"), this);
		m_forward = new QPushButton(tr("Forward"), this);
		m_delete = new QPushButton(tr("Delete for me"), this);
		m_done = new QPushButton(tr("Done"), this);
		m_done->setAccessibleName(tr("Choose no more lines"));
		row->addWidget(m_said);
		for (QPushButton *b : buttons())
			row->addWidget(b);
		connect(m_copy, &QPushButton::clicked, this, [this] { run(copy); });
		connect(m_forward, &QPushButton::clicked, this, [this] { run(forward); });
		connect(m_delete, &QPushButton::clicked, this, [this] { run(let_go); });
		connect(m_done, &QPushButton::clicked, this, [this] { run(done); });
		for (const Qt::Key key : { Qt::Key_Escape, Qt::Key_Back }) {
			auto *out = new QShortcut(QKeySequence(key), of, nullptr, nullptr, Qt::WidgetWithChildrenShortcut);

			connect(out, &QShortcut::activated, this, [this] { run(done); });
			m_out[key == Qt::Key_Back] = out;
		}
		choose(false);
	}
	std::function<void()> copy, forward, let_go, done;

	void choose(bool on)
	{
		setVisible(on);
		for (QShortcut *s : m_out)
			s->setEnabled(on);
	}
	bool choosing() const { return !isHidden(); }
	/* `n` CHOSEN, and how many of them may be sent on: a line taken back has nothing to send. */
	void tell(int n, int sendable)
	{
		m_said->setText(n ? tr("%n line(s) chosen", nullptr, n) : tr("Choose the lines to copy, forward or delete."));
		m_copy->setEnabled(n > 0);
		m_forward->setEnabled(n > 0 && n == sendable);
		m_delete->setEnabled(n > 0);
	}
	QString said() const { return m_said->text(); }
	QPushButton *forward_button() const { return m_forward; }
	QList<QPushButton *> buttons() const { return { m_copy, m_forward, m_delete, m_done }; }

      private:
	static void run(const std::function<void()> &act)
	{
		if (act)
			act();
	}
	QLabel *m_said;
	QPushButton *m_copy, *m_forward, *m_delete, *m_done;
	QShortcut *m_out[2];
};

#endif /* FZN_GUI_SEVERAL_LINES_H */
