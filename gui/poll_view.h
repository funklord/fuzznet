/*
 * gui/poll_view.h -- a poll in a conversation, sec 2272: what it says on its line, the page
 * where it is answered, and the one where it is asked.
 *
 * Both pages stand in the lines' place, as who has read a line does (line_people.h), and are
 * never a window of their own. A vote is not sent as an answer is touched: choosing is free,
 * and Vote says so to everybody. Who voted for what is shown by name, since everybody in the
 * conversation holds the votes.
 *
 * Header-only, with no Q_OBJECT, so a host needs no moc for it.
 */
#ifndef FZN_GUI_POLL_VIEW_H
#define FZN_GUI_POLL_VIEW_H

#include "plain_label.h"
#include "poll_words.h"
#include "press_again.h"
#include "type_here.h"
#include "own_way.h"
#include <qtkit/qtkit_announce.h>
#include <qtkit/qtkit_flow_layout.h>
#include <qtkit/qtkit_sheet.h>
#include <qtkit/qtkit_wrapping_check.h>

extern "C" {
#include "../local/rpc.h"
#include "../messages/reply.h"
}

#include <QByteArray>
#include <QCheckBox>
#include <QHBoxLayout>
#include <QKeyEvent>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QPushButton>
#include <QScrollArea>
#include <QStringList>
#include <QVBoxLayout>
#include <QVector>
#include <QWidget>

#include <functional>
#include <utility>

/* A POLL AS IT STANDS: who chose each option, this user as "you" first. */
struct fzn_poll_shown {
	QString question;
	QStringList options;
	QVector<QStringList> who;
	int people = 0;
	uint32_t chosen = 0; /* this user's vote that stands */
	bool any = false, ended = false, mine = false;

	/* ITS LINE among the others. */
	QString words() const
	{
		QString out = (any ? QObject::tr("Poll, several answers each: %1") : QObject::tr("Poll: %1")).arg(fzn_own_way(question));

		for (int i = 0; i < options.size(); i++)
			out += QStringLiteral("\n    ")
			       + (chosen >> i & 1u ? QObject::tr("%1: %2, with yours") : QObject::tr("%1: %2"))
			                 .arg(fzn_own_way(options[i]), QString::number(who[i].size()));
		out += QStringLiteral("\n    ") + voted();
		return out;
	}
	QString voted() const
	{
		const QString n = people ? QObject::tr("%n person(s) voted.", nullptr, people) : QObject::tr("Nobody has voted yet.");

		return ended ? QObject::tr("%1 It has ended.").arg(n) : n;
	}
};

class fzn_poll_votes : public QWidget {
      public:
	explicit fzn_poll_votes(QWidget *parent = nullptr) : QWidget(parent)
	{
		auto *col = new QVBoxLayout(this);
		auto *top = new QHBoxLayout;
		auto *row = new qtkit_flow_layout(nullptr, -1, -1, -1);

		fzn_no_margins(col);
		m_said = fzn_plain_label(this);
		m_said->setWordWrap(true);
		m_close = new QPushButton(tr("Close"), this);
		m_close->setAccessibleName(tr("Close the poll"));
		m_how = fzn_plain_label(this);
		m_how->setWordWrap(true);
		m_list = new QListWidget(this);
		m_list->setAccessibleName(tr("The answers, with who chose each"));
		m_list->setWordWrap(true);
		m_list->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
		m_vote = new QPushButton(tr("Vote"), this);
		m_end = new QPushButton(tr("End the poll"), this);
		top->addWidget(m_said, 1);
		top->addWidget(m_close, 0, Qt::AlignTop);
		row->addWidget(m_vote);
		row->addWidget(m_end);
		col->addLayout(top);
		col->addWidget(m_how);
		col->addWidget(m_list, 1);
		col->addLayout(row);
		connect(m_close, &QPushButton::clicked, [this]() { close_it(); });
		/* A TAP ON AN ANSWER'S WORDS TICKS IT, as on its box, which has by its release
		 * (new_group_view.cpp, sec 1508). */
		connect(m_list, &QListWidget::itemPressed, [this](QListWidgetItem *at) { m_pressed = (int)at->checkState(); });
		connect(m_list, &QListWidget::itemClicked, [this](QListWidgetItem *at) {
			const int was = m_pressed;

			m_pressed = -1;
			if ((at->flags() & Qt::ItemIsUserCheckable) && was == (int)at->checkState())
				at->setCheckState(was == (int)Qt::Checked ? Qt::Unchecked : Qt::Checked);
		});
		connect(m_list, &QListWidget::itemChanged, [this](QListWidgetItem *at) { ticked(at); });
		connect(m_vote, &QPushButton::clicked, [this]() { (void)vote(); });
		connect(m_end, &QPushButton::clicked, [this]() { (void)end(); });
		hide();
	}

	void on_open(std::function<void(bool on)> open) { m_open = std::move(open); }
	/* THIS USER'S VOTE, 0 to take it back, and the poll's end: each true where it was sent. */
	void on_vote(std::function<bool(const QByteArray &id, uint32_t choices)> send) { m_send = std::move(send); }
	void on_end(std::function<bool(const QByteArray &id)> end) { m_send_end = std::move(end); }

	void open(const QByteArray &id, const fzn_poll_shown &p)
	{
		m_id = id;
		m_sure.armed.clear();
		m_list->clear();
		read(p);
		show();
		if (m_open)
			m_open(true);
		m_list->setCurrentRow(0);
		m_list->setFocus();
		qtkit_announce(m_list, m_said->text() + QLatin1Char(' ') + m_how->text());
	}
	/* AS IT STANDS NOW: what this user has ticked and not sent stays ticked. */
	void read(const fzn_poll_shown &p)
	{
		const uint32_t ticks = m_list->count() && ticks_now() != m_chosen ? ticks_now() : p.chosen;

		m_filling = true;
		m_any = p.any;
		m_ended = p.ended;
		m_chosen = p.chosen;
		m_said->setText(p.question);
		while (m_list->count() < p.options.size())
			new QListWidgetItem(m_list);
		for (int i = 0; i < p.options.size(); i++) {
			QListWidgetItem *item = m_list->item(i);
			const QStringList &who = p.who[i];

			item->setText(who.isEmpty() ? tr("%1\nnobody").arg(fzn_own_way(p.options[i]))
			                            : tr("%1\n%2: %3").arg(fzn_own_way(p.options[i]), QString::number(who.size()), fzn_own_ways(who).join(tr(", "))));
			item->setFlags(p.ended ? Qt::ItemIsEnabled | Qt::ItemIsSelectable
			                       : Qt::ItemIsEnabled | Qt::ItemIsSelectable | Qt::ItemIsUserCheckable);
			/* ONE THAT CANNOT BE CHANGED has a box no screen reader is told of. */
			item->setData(Qt::AccessibleTextRole, p.ended && (p.chosen >> i & 1u) ? QVariant(tr("%1, your answer").arg(item->text())) : QVariant());
			item->setCheckState((p.ended ? p.chosen : ticks) >> i & 1u ? Qt::Checked : Qt::Unchecked);
		}
		m_filling = false;
		m_voted = p.voted();
		m_vote->setVisible(!p.ended);
		m_end->setVisible(p.mine && !p.ended);
		say();
	}
	const QByteArray &id() const { return m_id; }
	bool opened() const { return !isHidden(); }
	void close_it()
	{
		if (isHidden())
			return;
		hide();
		m_list->clear();
		m_id.clear();
		if (m_open)
			m_open(false);
	}
	bool vote()
	{
		if (m_ended || ticks_now() == m_chosen || !m_send)
			return false;
		return m_send(m_id, ticks_now());
	}
	/* ENDED FOR GOOD, so asked for twice. */
	bool end()
	{
		if (m_ended || !m_send_end)
			return false;
		if (!m_sure.confirmed(QStringLiteral("end"))) {
			m_how->setText(tr("Once it has ended nobody can vote or change their vote. Press again to end it."));
			qtkit_announce(m_how, m_how->text());
			return false;
		}
		return m_send_end(m_id);
	}
	QStringList rows() const
	{
		QStringList out;
		for (int i = 0; i < m_list->count(); i++)
			out << m_list->item(i)->text();
		return out;
	}
	QString said() const { return m_said->text() + QLatin1Char('|') + m_how->text(); }
	QString vote_words() const { return m_vote->isHidden() ? QString() : m_vote->text(); }
	bool may_vote() const { return !m_vote->isHidden() && m_vote->isEnabled(); }
	bool may_end() const { return !m_end->isHidden(); }
	void tick(int row, bool on) { m_list->item(row)->setCheckState(on ? Qt::Checked : Qt::Unchecked); }
	void set_least_height(int px)
	{
		for (QPushButton *b : { m_close, m_vote, m_end })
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
	uint32_t ticks_now() const
	{
		uint32_t out = 0;
		for (int i = 0; i < m_list->count(); i++)
			out |= m_list->item(i)->checkState() == Qt::Checked ? 1u << i : 0u;
		return out;
	}
	/* ONE ANSWER EACH: a new one takes the place of the one before. */
	void ticked(QListWidgetItem *at)
	{
		if (m_filling)
			return;
		if (!m_any && at->checkState() == Qt::Checked) {
			m_filling = true;
			for (int i = 0; i < m_list->count(); i++)
				if (m_list->item(i) != at)
					m_list->item(i)->setCheckState(Qt::Unchecked);
			m_filling = false;
		}
		say();
	}
	void say()
	{
		const uint32_t ticks = ticks_now();

		m_how->setText(m_ended       ? m_voted
		               : m_any       ? tr("Choose as many as you like. %1").arg(m_voted)
		                             : tr("Choose one. %1").arg(m_voted));
		m_vote->setText(!m_chosen ? tr("Vote") : ticks ? tr("Change your vote") : tr("Take back your vote"));
		m_vote->setEnabled(ticks != m_chosen);
	}

	std::function<void(bool)> m_open;
	std::function<bool(const QByteArray &, uint32_t)> m_send;
	std::function<bool(const QByteArray &)> m_send_end;
	fzn_press_again m_sure;
	QLabel *m_said, *m_how;
	QPushButton *m_close, *m_vote, *m_end;
	QListWidget *m_list;
	QByteArray m_id;
	QString m_voted;
	uint32_t m_chosen = 0;
	int m_pressed = -1;
	bool m_any = false, m_ended = false, m_filling = false;
};

/* A POLL BEING WRITTEN: its question and its answers, a field more as the last is filled. What
 * is written stays until it is sent or cancelled, whatever conversation is opened meanwhile. */
class fzn_poll_ask : public QWidget {
      public:
	explicit fzn_poll_ask(QWidget *parent = nullptr) : QWidget(parent)
	{
		auto *col = new QVBoxLayout(this);
		auto *row = new qtkit_flow_layout(nullptr, -1, -1, -1);

		fzn_no_margins(col);
		m_scroll = new QScrollArea(this);
		m_scroll->setWidgetResizable(true);
		m_scroll->setFrameShape(QFrame::NoFrame);
		m_scroll->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
		auto *page = new QWidget(m_scroll);
		m_fields = new QVBoxLayout(page);
		fzn_no_margins(m_fields);
		m_question = new QLineEdit(page);
		m_question->setPlaceholderText(tr("Your question"));
		m_question->setAccessibleName(tr("The poll's question"));
		m_question->setMaxLength(FZN_MESSAGE_TEXT_MAX);
		m_any = new qtkit_wrapping_check(tr("Several answers each"), page);
		m_fields->addWidget(m_question);
		m_fields->addWidget(m_any);
		m_fields->addStretch(1);
		m_scroll->setWidget(page);
		m_said = fzn_plain_label(this);
		m_said->setWordWrap(true);
		m_said->hide();
		m_ask = new QPushButton(tr("Ask"), this);
		m_ask->setAccessibleName(tr("Send the poll"));
		m_cancel = new QPushButton(tr("Cancel"), this);
		m_cancel->setAccessibleName(tr("Cancel the poll"));
		row->addWidget(m_ask);
		row->addWidget(m_cancel);
		col->addWidget(m_scroll, 1);
		col->addWidget(m_said);
		col->addLayout(row);
		connect(m_question, &QLineEdit::returnPressed, [this]() { next_after(-1); });
		connect(m_ask, &QPushButton::clicked, [this]() { (void)ask(); });
		connect(m_cancel, &QPushButton::clicked, [this]() {
			empty();
			close_it();
		});
		empty();
		hide();
	}

	void on_open(std::function<void(bool on)> open) { m_open = std::move(open); }
	/* THE POLL'S LINE, sent: true where it was. */
	void on_ask(std::function<bool(const QByteArray &text)> send) { m_send = std::move(send); }
	void open()
	{
		show();
		if (m_open)
			m_open(true);
		fzn_type_here(m_question);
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
	void set_question(const QString &q) { m_question->setText(q); }
	void set_option(int i, const QString &o) { m_options[i]->setText(o); }
	void set_any(bool on) { m_any->setChecked(on); }
	int options() const { return (int)m_options.size(); }
	QString said() const { return m_said->isHidden() ? QString() : m_said->text(); }
	/* SENT, or what is missing said. */
	bool ask()
	{
		const QByteArray question = m_question->text().simplified().toUtf8();
		QVector<QByteArray> options;
		char text[FZN_MESSAGE_TEXT_MAX + 1u];
		fzn_message_poll_t p;
		size_t n;

		for (QLineEdit *e : m_options) {
			const QByteArray o = e->text().simplified().toUtf8();

			if (o.isEmpty())
				continue;
			if (options.contains(o))
				return refuse(e, tr("\"%1\" is there twice.").arg(QString::fromUtf8(o)));
			if (o.size() > (int)FZN_MESSAGE_POLL_OPTION_MAX)
				return refuse(e, tr("\"%1...\" is too long for an answer.").arg(QString::fromUtf8(o).left(20)));
			options << o;
		}
		if (question.isEmpty())
			return refuse(m_question, tr("Write a question first."));
		if (options.size() < 2)
			return refuse(m_options[m_options[0]->text().simplified().isEmpty() ? 0 : 1],
			              tr("Write at least two answers to choose from."));
		memset(&p, 0, sizeof p);
		p.any = m_any->isChecked();
		p.question = question.constData();
		p.question_len = (size_t)question.size();
		for (const QByteArray &o : options) {
			p.option[p.options] = o.constData();
			p.option_len[p.options++] = (size_t)o.size();
		}
		n = fzn_message_poll_write(&p, text, sizeof text);
		if (!n)
			return refuse(m_question, tr("This is longer than a message can carry. Shorten the question or the answers."));
		if (!m_send || !m_send(QByteArray(text, (int)n)))
			return false;
		empty();
		close_it();
		return true;
	}
	void set_least_height(int px)
	{
		m_least = px;
		for (QPushButton *b : { m_ask, m_cancel })
			b->setMinimumHeight(px);
		m_question->setMinimumHeight(px);
		m_any->setMinimumHeight(px);
		for (QLineEdit *e : m_options)
			e->setMinimumHeight(px);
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
	bool refuse(QLineEdit *at, const QString &why)
	{
		m_said->setText(why);
		m_said->show();
		qtkit_announce(m_said, why);
		to(at);
		return false;
	}
	void to(QLineEdit *field)
	{
		fzn_type_here(field);
		m_scroll->ensureWidgetVisible(field);
	}
	/* RETURN GOES ON TO THE NEXT FIELD, and from the last empty one nowhere: a poll half
	 * written is not sent by a key. */
	void next_after(int i)
	{
		if (i + 1 < m_options.size())
			to(m_options[i + 1]);
	}
	void add_field()
	{
		const int i = (int)m_options.size();
		auto *e = new QLineEdit(m_scroll->widget());

		e->setPlaceholderText(tr("Answer %1").arg(i + 1));
		e->setAccessibleName(tr("Answer %1").arg(i + 1));
		e->setMaxLength(FZN_MESSAGE_POLL_OPTION_MAX);
		e->setMinimumHeight(m_least);
		m_fields->insertWidget(1 + i, e);
		QWidget::setTabOrder(i ? m_options.last() : m_question, e);
		m_options << e;
		connect(e, &QLineEdit::returnPressed, [this, i]() { next_after(i); });
		connect(e, &QLineEdit::textChanged, [this, i](const QString &now) {
			if (!now.trimmed().isEmpty() && i + 1 == m_options.size()
			    && m_options.size() < (int)FZN_MESSAGE_POLL_OPTIONS_MAX)
				add_field();
		});
	}
	void empty()
	{
		for (QLineEdit *e : m_options) {
			e->hide();
			e->deleteLater();
		}
		m_options.clear();
		m_question->clear();
		m_any->setChecked(false);
		m_said->hide();
		add_field();
		add_field();
	}

	std::function<void(bool)> m_open;
	std::function<bool(const QByteArray &)> m_send;
	QScrollArea *m_scroll;
	QVBoxLayout *m_fields;
	QLineEdit *m_question;
	QVector<QLineEdit *> m_options;
	QCheckBox *m_any;
	QLabel *m_said;
	QPushButton *m_ask, *m_cancel;
	int m_least = 0;
};

#endif /* FZN_GUI_POLL_VIEW_H */
