/* The code that lets people into a group: group_code_view.h, fuzznet sec 2270. */
#include "group_code_view.h"
#include "ask_aside.h"
#include "combo.h"
#include "compact.h"
#include "count_words.h"
#include "plain_label.h"
#include "qr_view.h"
#include "rpc_ask.h"
#include "own_way.h"
#include "tab_as_read.h"

#include <qtkit/qtkit_announce.h>
#include <qtkit/qtkit_flow_layout.h>

#include <QClipboard>
#include <QComboBox>
#include <QDateTime>
#include <QGuiApplication>
#include <QLabel>
#include <QLocale>
#include <QPushButton>
#include <QVBoxLayout>

#include <string.h>

fzn_group_code_view::fzn_group_code_view(fzn_notebook_view_ask_t ask, void *ask_ctx, QWidget *parent)
    : QWidget(parent), m_aside(new fzn_ask_aside(this, ask, ask_ctx))
{
	setAccessibleName(tr("A code to join the group by"));
	m_said = fzn_plain_label(this);
	m_said->setWordWrap(true);
	m_qr = new fzn_qr_view(this);
	m_qr->setAccessibleName(tr("The group's code, to scan"));
	m_days = new fzn_combo_box(this);
	m_days->addItem(tr("Good for a day"), 1);
	m_days->addItem(tr("Good for a week"), 7);
	m_days->addItem(tr("Good for a month"), 30);
	m_days->setCurrentIndex(1);
	m_days->setAccessibleName(tr("How long the new code is good for"));
	m_copy = new QPushButton(tr("Copy the code"), this);
	m_make = new QPushButton(tr("Make a code"), this);
	m_end = new QPushButton(tr("Take it back"), this);
	m_end->setToolTip(tr("Nobody more comes in by this code"));
	m_status = fzn_plain_label(this);
	m_status->setWordWrap(true);
	/* HEARD TOO, sec 2450, by who cannot see it change. */
	qtkit_announce_changes(m_status);

	auto *col = new QVBoxLayout(this);
	fzn_no_margins(col);
	col->addWidget(m_said);
	col->addWidget(m_qr);
	auto *code_row = new qtkit_flow_layout(nullptr, 0, -1, -1);
	code_row->addWidget(m_copy);
	code_row->addWidget(m_end);
	col->addLayout(code_row);
	auto *make_row = new qtkit_flow_layout(nullptr, 0, -1, -1);
	make_row->addWidget(m_days);
	make_row->addWidget(m_make);
	col->addLayout(make_row);
	col->addWidget(m_status);
	col->addStretch(1);

	connect(m_copy, &QPushButton::clicked, [this]() { (void)copy(); });
	connect(m_make, &QPushButton::clicked, [this]() {
		/* THE CODE SENT OUT BEFORE STOPS WORKING, so asked again where there is one. */
		if (m_code.isEmpty() || m_again.confirmed(QStringLiteral("make")))
			(void)make(m_days->currentData().toUInt());
		else
			m_status->setText(tr("Press New code again: the one you gave out before lets nobody in then."));
	});
	connect(m_end, &QPushButton::clicked, [this]() {
		if (m_again.confirmed(QStringLiteral("end")))
			(void)take_back();
		else
			m_status->setText(tr("Press Take it back again: nobody more comes in by the code then."));
	});
	draw();
	fzn_tab_as_read(this);
}

fzn_group_code_view::~fzn_group_code_view() { delete m_aside; }

QString fzn_group_code_view::said() const { return m_said->text(); }

QString fzn_group_code_view::status() const { return m_status->text(); }

void fzn_group_code_view::set_group(const QByteArray &id, const QString &name)
{
	if (id != m_id) {
		m_id = id;
		m_code.clear();
		m_known = false;
		m_again = fzn_press_again();
		m_status->clear();
	}
	m_name = name;
	draw();
}

void fzn_group_code_view::draw()
{
	const bool open = !m_code.isEmpty();

	m_said->setText(!open ? tr("With a code, people join %1 without your having to add each of them.").arg(fzn_own_way(m_name))
	                      : tr("Whoever has this code can join %1 until %2, while this device is on: it is the one that lets them in. %3")
	                                .arg(fzn_own_way(m_name), QLocale().toString(QDateTime::fromSecsSinceEpoch((qint64)m_until), QLocale::ShortFormat),
	                                     m_used ? tr("%1 came in by it.").arg(fzn_count_words(m_used, "person", "people"))
	                                            : tr("Nobody has come in by it yet.")));
	m_qr->show_text(m_code, FZN_QR_LEVEL_L);
	m_qr->setVisible(open && m_qr->has_code());
	m_copy->setVisible(open);
	m_end->setVisible(open);
	m_make->setText(open ? tr("New code") : tr("Make a code"));
	m_make->setEnabled(m_known && m_id.size() == 32);
	m_days->setEnabled(m_make->isEnabled());
}

bool fzn_group_code_view::read() { return ask_for(0u); }

bool fzn_group_code_view::make(unsigned days) { return days && ask_for(days); }

bool fzn_group_code_view::ask_for(unsigned days)
{
	const QByteArray id = m_id;

	if (id.size() != 32)
		return false;
	return m_aside->start([this, id, days, answer = m_answer, ctx = m_answer_ctx](fzn_gui_rpc *rpc) -> std::function<void()> {
		fzn_rpc_group_code_t code;
		QString why;

		if (answer) {
			rpc->c.binary_answer = answer;
			rpc->c.binary_ctx = ctx;
		}
		memset(&code, 0, sizeof(code));
		if (fzn_rpc_group_code(&rpc->c, (const uint8_t *)id.constData(), days, &code) != FZN_RPC_OK)
			why = QString::fromUtf8(fzn_gui_rpc_silent(rpc));
		const QString text = QString::fromLatin1(code.text);
		const quint64 until = code.expires_at;
		const unsigned used = code.used;
		return [this, id, days, why, text, until, used]() {
			if (id != m_id)
				return;
			if (!why.isEmpty()) {
				m_status->setText(days ? tr("No code was made: %1").arg(why) : tr("The code could not be read: %1").arg(why));
				return;
			}
			m_known = true;
			m_code = text;
			m_until = until;
			m_used = used;
			if (days)
				m_status->setText(tr("Show the code to scan, or copy it and send it."));
			draw();
		};
	});
}

bool fzn_group_code_view::take_back()
{
	const QByteArray id = m_id;

	if (m_code.isEmpty())
		return false;
	return m_aside->start([this, id, answer = m_answer, ctx = m_answer_ctx](fzn_gui_rpc *rpc) -> std::function<void()> {
		QString why;

		if (answer) {
			rpc->c.binary_answer = answer;
			rpc->c.binary_ctx = ctx;
		}
		if (fzn_rpc_group_code_end(&rpc->c, (const uint8_t *)id.constData()) != FZN_RPC_OK)
			why = QString::fromUtf8(fzn_gui_rpc_silent(rpc));
		return [this, id, why]() {
			if (id != m_id)
				return;
			if (why.isEmpty())
				m_code.clear();
			m_status->setText(why.isEmpty() ? tr("The code is taken back: nobody more comes in by it.")
			                                : tr("The code was not taken back: %1").arg(why));
			draw();
		};
	});
}

bool fzn_group_code_view::copy()
{
	if (m_code.isEmpty())
		return false;
	QGuiApplication::clipboard()->setText(m_code);
	m_status->setText(tr("The code is copied: send it to whom you want in %1.").arg(fzn_own_way(m_name)));
	return true;
}
