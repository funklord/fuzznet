/* Joining a group by a code: group_join_view.h, fuzznet sec 2270. */
#include "group_join_view.h"
#include "ask_aside.h"
#include "compact.h"
#include "plain_label.h"
#include "rpc_ask.h"
#include "tab_as_read.h"
#include "type_here.h"
#include "own_way.h"

#include <qtkit/qtkit_announce.h>
#include <qtkit/qtkit_field.h>

#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QTimer>
#include <QVBoxLayout>

#include <string.h>

#include <vector>

#define GROUP_JOIN_AGAIN_MS 2000

fzn_group_join_view::fzn_group_join_view(fzn_notebook_view_ask_t ask, void *ask_ctx, QWidget *parent)
    : QWidget(parent), m_aside(new fzn_ask_aside(this, ask, ask_ctx)), m_reading(new fzn_ask_aside(this, ask, ask_ctx))
{
	setAccessibleName(tr("Join a group by a code"));
	m_code = new QLineEdit(this);
	m_code->setPlaceholderText(tr("The group's code, as they sent it (FZG1:...)"));
	m_code->setAccessibleName(tr("The group's code"));
	m_look = new QPushButton(tr("Next"), this);
	m_look->setAccessibleName(tr("See whose group it is"));
	m_about = fzn_plain_label(this);
	m_about->setWordWrap(true);
	m_self = new QLineEdit(this);
	m_self->setPlaceholderText(tr("Your name, as the people in it read it"));
	m_self->setAccessibleName(tr("Your name, as the people in it read it"));
	m_join = new QPushButton(tr("Join"), this);
	m_asked_box = new QWidget(this);
	m_asked_col = new QVBoxLayout(m_asked_box);
	fzn_no_margins(m_asked_col);
	m_status = fzn_plain_label(this);
	m_status->setWordWrap(true);
	/* HEARD TOO, sec 2450, by who cannot see it change. */
	qtkit_announce_changes(m_status);

	auto *col = new QVBoxLayout(this);
	fzn_no_margins(col);
	auto *line = new QHBoxLayout;
	line->addWidget(m_code, 1);
	line->addWidget(m_look);
	col->addLayout(line);
	col->addWidget(m_about);
	col->addWidget(m_self);
	col->addWidget(m_join, 0, Qt::AlignLeft);
	col->addWidget(m_status);
	col->addWidget(m_asked_box);
	col->addStretch(1);
	m_about->hide();
	m_self->hide();
	m_join->hide();
	m_asked_box->hide();
	qtkit_enter_key(m_code, Qt::EnterKeyNext);
	qtkit_enter_key(m_self, Qt::EnterKeySend);
	connect(m_look, &QPushButton::clicked, [this]() { (void)look(m_code->text()); });
	connect(m_code, &QLineEdit::returnPressed, m_look, &QPushButton::click);
	/* ANOTHER CODE TYPED is not the one that was looked at. */
	connect(m_code, &QLineEdit::textChanged, [this](const QString &now) {
		if (now.trimmed() == m_looked)
			return;
		m_looked.clear();
		m_about->hide();
		m_self->hide();
		m_join->hide();
	});
	connect(m_join, &QPushButton::clicked, [this]() { (void)join(m_self->text()); });
	connect(m_self, &QLineEdit::returnPressed, m_join, &QPushButton::click);
	m_again = new QTimer(this);
	m_again->setInterval(GROUP_JOIN_AGAIN_MS);
	connect(m_again, &QTimer::timeout, [this]() {
		if (isVisible())
			(void)refresh();
	});
	fzn_tab_as_read(this);
}

fzn_group_join_view::~fzn_group_join_view()
{
	delete m_aside;
	delete m_reading;
}

bool fzn_group_join_view::is_code(const QString &text) { return text.trimmed().startsWith(QLatin1String("FZG1:")); }

QString fzn_group_join_view::about() const { return m_about->isHidden() ? QString() : m_about->text(); }

bool fzn_group_join_view::may_join() const { return !m_join->isHidden(); }

bool fzn_group_join_view::name_wanted() const { return !m_self->isHidden(); }

QString fzn_group_join_view::status() const { return m_status->text(); }

fzn_group_join_view::one fzn_group_join_view::one_of(const void *row)
{
	const auto *r = static_cast<const fzn_rpc_group_join_t *>(row);

	return { QByteArray((const char *)r->group, 32), QString::fromUtf8(r->name), QString::fromUtf8(r->by), QString::fromUtf8(r->why),
		 (int)r->state };
}

QString fzn_group_join_view::named(const one &o)
{
	const QString group = o.name.isEmpty() ? tr("a group with no name") : o.name;

	/* THEIR OWN WORD, marked as a stranger's name is in a group (sec 2267). */
	return o.by.isEmpty() ? group : tr("%1, by ~%2").arg(fzn_own_way(group), fzn_own_way(o.by));
}

QString fzn_group_join_view::said(const one &o)
{
	switch (o.state) {
	case FZN_RPC_GROUP_JOIN_ASKING:
		return tr("%1: asking. The device that made the code has to be on; it is asked again until it answers.").arg(fzn_own_way(named(o)));
	case FZN_RPC_GROUP_JOIN_LET_IN:
		return tr("%1: you are let in, and the group is on its way.").arg(fzn_own_way(named(o)));
	case FZN_RPC_GROUP_JOIN_REFUSED:
		return tr("%1: not joined. %2").arg(fzn_own_way(named(o)), o.why);
	default:
		return named(o);
	}
}

void fzn_group_join_view::show_about(const one &o)
{
	const bool open = o.state == FZN_RPC_GROUP_JOIN_LOOKED;

	m_about->setText(open                                      ? tr("Join %1?").arg(fzn_own_way(named(o)))
	                 : o.state == FZN_RPC_GROUP_JOIN_IN        ? tr("You are in %1 already.").arg(fzn_own_way(named(o)))
	                 : o.state == FZN_RPC_GROUP_JOIN_OVER      ? tr("The code for %1 has run out. Ask for a new one.").arg(fzn_own_way(named(o)))
	                                                           : said(o));
	m_about->show();
	m_self->setVisible(open && m_own.isEmpty());
	m_join->setVisible(open);
	if (!m_self->isHidden())
		fzn_type_here(m_self);
}

bool fzn_group_join_view::look(const QString &text)
{
	/* A CODE MAY COME WRAPPED by what carried it, and has no space of its own. */
	const QString code = text.simplified().remove(QLatin1Char(' '));
	const QByteArray bytes = code.toLatin1();

	if (code.isEmpty()) {
		m_status->setText(tr("Paste the code they sent you."));
		return false;
	}
	m_code->setText(code);
	const bool begun = m_aside->start([this, bytes, code, answer = m_answer, ctx = m_answer_ctx](fzn_gui_rpc *rpc) -> std::function<void()> {
		static const uint8_t own[32] = { 0 };
		fzn_rpc_group_join_t j;
		fzn_rpc_name_row_t first;
		size_t n = 0;
		QString why, me;

		if (answer) {
			rpc->c.binary_answer = answer;
			rpc->c.binary_ctx = ctx;
		}
		if (fzn_rpc_group_join(&rpc->c, bytes.constData(), (size_t)bytes.size(), 0, nullptr, 0, &j) != FZN_RPC_OK)
			why = QString::fromUtf8(fzn_gui_rpc_silent(rpc));
		/* THIS USER'S OWN NAME is told first, where they said one. */
		else if (fzn_rpc_name_list(&rpc->c, &first, 1, &n) == FZN_RPC_OK && n && memcmp(first.key, own, 32) == 0)
			me = QString::fromUtf8(first.name);
		const one o = why.isEmpty() ? one_of(&j) : one();
		return [this, why, me, o, code]() {
			if (m_code->text() != code)
				return;
			m_status->setText(why.isEmpty() ? QString() : tr("The code could not be used: %1").arg(why));
			if (!why.isEmpty())
				return;
			m_looked = code;
			m_own = me;
			show_about(o);
		};
	});
	if (!begun)
		m_status->setText(tr("One thing is still on its way: try again in a moment."));
	return begun;
}

bool fzn_group_join_view::join(const QString &self)
{
	const QByteArray code = m_looked.toLatin1(), me = self.trimmed().toUtf8();

	if (m_looked.isEmpty() || m_join->isHidden())
		return false;
	if (m_own.isEmpty() && me.isEmpty()) {
		fzn_type_here(m_self);
		m_status->setText(tr("Give your name: the people in the group read nothing else of you."));
		return false;
	}
	const QByteArray sent = m_own.isEmpty() ? me : QByteArray();
	const bool begun = m_aside->start([this, code, sent, answer = m_answer, ctx = m_answer_ctx](fzn_gui_rpc *rpc) -> std::function<void()> {
		fzn_rpc_group_join_t j;
		QString why;

		if (answer) {
			rpc->c.binary_answer = answer;
			rpc->c.binary_ctx = ctx;
		}
		if (fzn_rpc_group_join(&rpc->c, code.constData(), (size_t)code.size(), 1, sent.constData(), (size_t)sent.size(), &j) != FZN_RPC_OK)
			why = QString::fromUtf8(fzn_gui_rpc_silent(rpc));
		return [this, why]() {
			if (!why.isEmpty()) {
				m_status->setText(tr("The group was not asked: %1").arg(why));
				return;
			}
			m_looked.clear();
			m_code->clear();
			m_about->hide();
			m_self->hide();
			m_join->hide();
			m_status->clear();
			(void)refresh();
		};
	});
	if (!begun)
		m_status->setText(tr("One thing is still on its way: try again in a moment."));
	return begun;
}

bool fzn_group_join_view::refresh()
{
	return m_reading->start([this, answer = m_answer, ctx = m_answer_ctx](fzn_gui_rpc *rpc) -> std::function<void()> {
		std::vector<fzn_rpc_group_join_t> rows(8);
		size_t n = 0;
		int rc;

		if (answer) {
			rpc->c.binary_answer = answer;
			rpc->c.binary_ctx = ctx;
		}
		while ((rc = fzn_rpc_group_join_list(&rpc->c, rows.data(), rows.size(), &n)) == FZN_RPC_OK && n > rows.size())
			rows.resize(n);
		/* A NODE OF BEFORE, or one that does not answer: what is shown stays. */
		if (rc != FZN_RPC_OK)
			return nullptr;
		QList<one> now;
		for (size_t i = 0; i < n; i++)
			now << one_of(&rows[i]);
		return [this, now]() {
			bool waiting = false;

			for (const one &o : now)
				waiting = waiting || o.state != FZN_RPC_GROUP_JOIN_REFUSED;
			/* ONE GONE FROM THE LIST that was not let go of here is among this user's groups
			 * now: the node keeps one until then, or refused. */
			for (const one &o : m_rows) {
				bool there = false;

				for (const one &k : now)
					there = there || k.group == o.group;
				if (there || o.state == FZN_RPC_GROUP_JOIN_REFUSED || m_ended.removeAll(o.group))
					continue;
				m_status->setText(tr("You are in %1 now.").arg(o.name.isEmpty() ? tr("the group") : o.name));
				if (m_joined)
					m_joined(o.name);
			}
			if (waiting)
				m_again->start();
			else
				m_again->stop();
			if (now == m_rows)
				return;
			m_rows = now;
			draw_asked();
		};
	});
}

void fzn_group_join_view::draw_asked()
{
	/* THE ROWS MADE ANEW as they changed, a few at most. */
	while (QLayoutItem *item = m_asked_col->takeAt(0)) {
		if (item->widget()) {
			item->widget()->hide();
			item->widget()->deleteLater();
		}
		delete item;
	}
	for (int i = 0; i < m_rows.size(); i++) {
		auto *row = new QWidget(m_asked_box);
		auto *side = new QHBoxLayout(row);
		auto *words = fzn_plain_label(said(m_rows[i]), row);
		auto *button = new QPushButton(m_rows[i].state == FZN_RPC_GROUP_JOIN_REFUSED ? tr("Dismiss") : tr("Stop asking"), row);

		fzn_no_margins(side);
		words->setWordWrap(true);
		button->setAccessibleName(tr("%1: %2").arg(button->text(), fzn_own_way(named(m_rows[i]))));
		side->addWidget(words, 1);
		side->addWidget(button, 0, Qt::AlignTop);
		const QByteArray group = m_rows[i].group;
		connect(button, &QPushButton::clicked, [this, group]() {
			for (int k = 0; k < m_rows.size(); k++)
				if (m_rows[k].group == group) {
					(void)end(k);
					return;
				}
		});
		m_asked_col->addWidget(row);
	}
	m_asked_box->setVisible(!m_rows.isEmpty());
}

QStringList fzn_group_join_view::asked() const
{
	QStringList out;

	for (const one &o : m_rows)
		out << said(o);
	return out;
}

bool fzn_group_join_view::end(int row)
{
	if (row < 0 || row >= m_rows.size())
		return false;
	const QByteArray group = m_rows[row].group;
	return m_aside->start([this, group, answer = m_answer, ctx = m_answer_ctx](fzn_gui_rpc *rpc) -> std::function<void()> {
		QString why;

		if (answer) {
			rpc->c.binary_answer = answer;
			rpc->c.binary_ctx = ctx;
		}
		if (fzn_rpc_group_join_end(&rpc->c, (const uint8_t *)group.constData()) != FZN_RPC_OK)
			why = QString::fromUtf8(fzn_gui_rpc_silent(rpc));
		return [this, group, why]() {
			if (why.isEmpty())
				m_ended << group;
			else
				m_status->setText(why);
			(void)refresh();
		};
	});
}
