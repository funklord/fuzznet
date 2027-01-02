/* This host's legs, as a widget: leg_view.h, sec 1210. */
#include "leg_view.h"
#include <qtkit/qtkit_announce.h>
#include "plain_label.h"
#include "phone_layout.h"
#include "size_words.h"
#include "span_words.h"
#include "combo.h"
#include <qtkit/qtkit_refill.h>
#include "rpc_ask.h"
#include "tab_as_read.h"

#include <QHeaderView>
#include <QLabel>
#include <QResizeEvent>
#include <QTableWidget>
#include <QVBoxLayout>
#include <QHBoxLayout>
#include <QVariant>

#include <string.h>

enum { COL_ADDRESS, COL_OVER, COL_LATENCY, COL_ANSWERED, COL_COST, COL_BUDGET, COLS };

/* AN AGE, as a person says it: seconds, minutes or hours. */
static QString ago(uint64_t ms)
{
	const uint64_t s = ms / 1000u;

	if (s < 120u)
		return QObject::tr("%1 s").arg(s);
	if (s < 7200u)
		return QObject::tr("%1 min").arg(s / 60u);
	return QObject::tr("%1 h").arg(s / 3600u);
}

fzn_leg_view::fzn_leg_view(fzn_notebook_view_ask_t ask, void *ask_ctx, QWidget *parent)
    : QWidget(parent), m_rpc(new fzn_gui_rpc)
{
	/* TOLD WHEN A HOST PINS THE LAYOUT, sec 1580. */
	fzn_phone_layout_watch(this);
	fzn_gui_rpc_init(m_rpc, ask, ask_ctx);
	m_summary = fzn_plain_label(this);
	m_summary->setWordWrap(true);
	m_table = new QTableWidget(0, COLS, this);
	m_table->setHorizontalHeaderLabels(
	        { tr("Address"), tr("Over"), tr("Latency"), tr("Answered"), tr("Cost"), tr("Budget") });
	m_table->horizontalHeader()->setStretchLastSection(true);
	/* NO ROW NUMBERS, which say nothing and take a phone's room (sec 1705). */
	m_table->verticalHeader()->hide();
	m_table->setEditTriggers(QAbstractItemView::NoEditTriggers);
	m_table->setSelectionBehavior(QAbstractItemView::SelectRows);
	m_table->setAccessibleName(tr("This host's legs"));
	/* A LEG's BUDGET, sec 1728: `net/budget` chosen where the budgets are
	 * shown, as a phone's data limit is, a handful rather than bytes to
	 * type. Wrapped, so the sentence fits a 320 px screen. */
	auto *budget_row = new QHBoxLayout;
	auto *fetch = fzn_plain_label(tr("Fetch files over each leg until it has carried"), this);
	fetch->setWordWrap(true);
	m_budget = new fzn_combo_box(this);
	m_budget->setObjectName(QStringLiteral("leg_budget"));
	/* AS WIDE AS ITS WORDS, read again as its items are filled: sized when
	 * first shown, it showed 72 of the 114 px "Default (no limit)" wants
	 * (fuzzypickles' a11y walk). */
	m_budget->setSizeAdjustPolicy(QComboBox::AdjustToContents);
	m_budget->setAccessibleName(tr("How much a leg may carry before no file is fetched over it"));
	m_budget_per = fzn_plain_label(this);
	m_budget_per->setWordWrap(true);
	budget_row->addWidget(fetch);
	budget_row->addWidget(m_budget);
	budget_row->addWidget(m_budget_per);
	budget_row->addStretch(1);
	/* A CONNECTION PAID BY AMOUNT, sec 2400: what the system says followed, or a person's word
	 * over it, as each phone's own "treat as metered" is. */
	auto *metered_row = new QHBoxLayout;
	auto *paid = fzn_plain_label(tr("This connection is paid by amount"), this);
	paid->setWordWrap(true);
	m_metered = new fzn_combo_box(this);
	m_metered->setObjectName(QStringLiteral("leg_metered"));
	m_metered->setSizeAdjustPolicy(QComboBox::AdjustToContents);
	m_metered->setAccessibleName(tr("Whether this connection is paid by amount, so that large files wait for another"));
	metered_row->addWidget(paid);
	metered_row->addWidget(m_metered);
	metered_row->addStretch(1);
	m_waits = fzn_plain_label(this);
	m_waits->setWordWrap(true);
	m_status = fzn_plain_label(this);
	qtkit_announce_changes(m_status);
	m_status->setWordWrap(true);
	auto *col = new QVBoxLayout(this);
	col->addWidget(m_summary);
	col->addWidget(m_table, 1);
	col->addLayout(budget_row);
	col->addLayout(metered_row);
	col->addWidget(m_waits);
	col->addWidget(m_status);
	connect(m_metered, QOverload<int>::of(&QComboBox::activated), [this](int i) { (void)choose_metered(i); });
	connect(m_budget, QOverload<int>::of(&QComboBox::activated), [this](int i) { (void)choose_budget(i); });
	fzn_tab_as_read(this);
}

/* ---- a leg's budget, sec 1728 ---------------------------------------------------- */

/* The budgets offered, in bytes. Unset is no limit, as is 0. */
static const uint64_t budgets[] = { 50ull << 20, 200ull << 20, 1ull << 30, 5ull << 30 };

static QString budget_words(uint64_t bytes)
{
	if (!bytes)
		return QObject::tr("no limit");
	if (bytes % (1ull << 30) == 0)
		return QObject::tr("%1 GB").arg(bytes >> 30);
	if (bytes % (1ull << 20) == 0)
		return QObject::tr("%1 MB").arg(bytes >> 20);
	return fzn_size_words(bytes);
}

/* THE CHOOSER AS THE HOST HOLDS IT: Default (no limit), the handful, and
 * a value set elsewhere shown as itself. */
void fzn_leg_view::read_budget()
{
	fzn_rpc_config_get_resp_t got;

	QList<qtkit_combo_item> items;
	int at = 0;

	memset(&got, 0, sizeof got);
	m_budget_per->setText(tr("%1; messages still cross it.").arg(fzn_per_words(m_window_s)));
	items.append({ tr("Default (no limit)"), QVariant() });
	for (uint64_t b : budgets)
		items.append({ budget_words(b), QVariant((qulonglong)b) });
	if (fzn_rpc_config_get(&m_rpc->c, "net.budget", 10, &got) == FZN_RPC_OK && got.set_at) {
		bool ok = false;
		const uint64_t now = QString::fromUtf8(got.value, (int)got.value_len).trimmed().toULongLong(&ok);

		if (ok) {
			for (at = 1; at < items.size() && items[at].data != QVariant((qulonglong)now); at++)
				;
			if (at == items.size())
				items.append({ budget_words(now), QVariant((qulonglong)now) });
		}
	}
	/* NOT UNDER A PERSON CHOOSING, sec 1735. */
	m_budget_reading = true;
	(void)qtkit_fill_combo(m_budget, items, at);
	m_budget_reading = false;
}

QStringList fzn_leg_view::budget_choices() const
{
	QStringList out;

	for (int i = 0; i < m_budget->count(); i++)
		out << m_budget->itemText(i);
	return out;
}

int fzn_leg_view::budget_chosen() const { return m_budget->currentIndex(); }

/* CHOSEN: a budget set for this host; Default cleared, so it follows the
 * default and is never written as a value. */
bool fzn_leg_view::choose_budget(int choice)
{
	if (m_budget_reading || choice < 0 || choice >= m_budget->count())
		return false;
	const QVariant data = m_budget->itemData(choice);
	const QByteArray v = QByteArray::number(data.toULongLong());
	const int rc = data.isValid()
	                       ? fzn_rpc_config_set(&m_rpc->c, "net.budget", 10, v.constData(), (size_t)v.size(), nullptr,
	                                            0, nullptr)
	                       : fzn_rpc_config_clear(&m_rpc->c, "net.budget", 10);
	const QString why = QString::fromUtf8(fzn_gui_rpc_silent(m_rpc));

	(void)refresh();
	if (rc != FZN_RPC_OK) {
		m_status->setText(tr("Not changed: %1").arg(why));
		return false;
	}
	m_status->setText(data.isValid() ? tr("Files are fetched over each leg until it has carried %1 %2 now.")
	                                           .arg(budget_words(data.toULongLong()))
	                                           .arg(fzn_per_words(m_window_s))
	                                 : tr("Files are fetched over each leg without a limit now."));
	return true;
}

/* THE CONNECTION AS THE NODE KNOWS IT; neither shown by a node from before. */
void fzn_leg_view::read_metered()
{
	fzn_rpc_metered_t m;
	const bool known = fzn_rpc_metered(&m_rpc->c, &m) == FZN_RPC_OK;

	m_metered->setEnabled(known);
	m_waits->setVisible(known);
	if (!known)
		return;
	const fzn_rpc_metered_word_t says = m.program ? m.program : m.system;
	QList<qtkit_combo_item> items;

	items.append({ says == FZN_RPC_METERED_PAID   ? tr("Default (the system says yes)")
	               : says == FZN_RPC_METERED_FREE ? tr("Default (the system says no)")
	                                              : tr("Default (the system does not say)"),
	               QVariant() });
	items.append({ tr("Always"), QVariant(true) });
	items.append({ tr("Never"), QVariant(false) });
	m_budget_reading = true;
	(void)qtkit_fill_combo(m_metered, items, m.chosen == FZN_RPC_METERED_PAID ? 1 : m.chosen == FZN_RPC_METERED_FREE ? 2 : 0);
	m_budget_reading = false;
	m_waits->setText(!m.metered ? tr("Files of any size are copied between your devices over it.")
	                 : m.now    ? tr("Large files move over it now, as you chose, until it is another.")
	                            : tr("Files over %1 that nobody asked for wait for Wi-Fi. Messages, and what you ask for, go on.")
	                                       .arg(budget_words(m.limit)));
}

QStringList fzn_leg_view::metered_choices() const
{
	QStringList out;

	for (int i = 0; i < m_metered->count(); i++)
		out << m_metered->itemText(i);
	return out;
}

int fzn_leg_view::metered_chosen() const { return m_metered->currentIndex(); }
QString fzn_leg_view::waits() const { return m_waits->text(); }

bool fzn_leg_view::choose_metered(int choice)
{
	if (m_budget_reading || choice < 0 || choice >= m_metered->count())
		return false;
	const QVariant data = m_metered->itemData(choice);
	const char *v = data.toBool() ? "on" : "off";
	const int rc = data.isValid() ? fzn_rpc_config_set(&m_rpc->c, "net.metered", 11, v, strlen(v), nullptr, 0, nullptr)
	                              : fzn_rpc_config_clear(&m_rpc->c, "net.metered", 11);
	const QString why = QString::fromUtf8(fzn_gui_rpc_silent(m_rpc));

	(void)refresh();
	m_status->setText(rc != FZN_RPC_OK                  ? tr("Not changed: %1").arg(why)
	                  : !data.isValid()                 ? tr("This device follows what the system says now.")
	                  : data.toBool()                   ? tr("Large files wait now, whatever the system says of this connection.")
	                                                    : tr("Files of any size move now, whatever the system says of this connection."));
	return rc == FZN_RPC_OK;
}

QString fzn_leg_view::status() const { return m_status->text(); }

fzn_leg_view::~fzn_leg_view() { delete m_rpc; }

bool fzn_leg_view::refresh()
{
	auto *legs = new fzn_rpc_leg_list_resp_t;
	size_t answering = 0, i;

	if (fzn_rpc_leg_list(&m_rpc->c, legs) != FZN_RPC_OK) {
		m_summary->setText(QString::fromUtf8(fzn_gui_rpc_silent(m_rpc)));
		m_table->setRowCount(0);
		delete legs;
		return m_rpc->c.answered;
	}
	m_table->setRowCount((int)legs->count);
	/* THE WINDOW AS THE LEGS SAY IT, a day unless set. */
	if (legs->count && legs->entries[0].budget_window_ms)
		m_window_s = legs->entries[0].budget_window_ms / 1000u;
	for (i = 0; i < legs->count; i++) {
		const fzn_rpc_leg_entry_t *l = &legs->entries[i];
		char over[24];
		QStringList why;

		answering += l->replied > 0;
		/* THE PREDICATE, NOT THE VALUE: a leg measured at 0 ms is a fast one,
		 * and one never answered has no latency and no cost at all. */
		QString answered = tr("%1 of %2").arg(l->replied).arg(l->sent);
		if (l->consecutive_failures)
			answered += tr(", %1 lost in a row").arg(l->consecutive_failures);
		/* UNLIMITED is every leg's state until `net/budget` is set, so it is
		 * said, rather than drawn as a budget of nothing fully spent. */
		const QString budget = l->budget_limit
		                               ? tr("%1 of %2").arg(fzn_size_words(l->budget_spent), fzn_size_words(l->budget_limit))
		                               : tr("unlimited");
		/* WHAT CARRIES IT, sec 1910: a way the node runs is at 127.0.0.1, which says nothing. */
		const QString by = QString::fromUtf8(l->carried_by, (int)l->carried_by_len);
		const QString way = by.startsWith(QLatin1String("tcp:")) ? tr("TCP to %1").arg(by.mid(4))
		                    : by.startsWith(QLatin1String("ssh:")) ? tr("ssh to %1").arg(by.mid(4))
		                                                           : QString::fromLatin1(fzn_rpc_transport_name(l->transport, over, sizeof over));
		const QString cells[COLS] = {
			QString::fromUtf8(l->address, (int)l->address_len),
			way,
			l->replied ? tr("%1 ms").arg(l->rtt_ms) : tr("unmeasured"),
			answered,
			l->replied && l->cost ? tr("%1 ms").arg(l->cost) : QStringLiteral("-"),
			budget,
		};
		for (int k = 0; k < COLS; k++)
			m_table->setItem((int)i, k, new QTableWidgetItem(cells[k]));
		if (l->sent)
			why << tr("last asked %1 ago").arg(ago(l->since_attempt_ms))
			    << (l->replied ? tr("last answered %1 ago").arg(ago(l->since_success_ms))
			                   : tr("never answered"));
		if (l->outstanding)
			why << tr("an ask is out and unanswered");
		if (!l->in_use)
			why << tr("no peer is reached at this address now");
		if (l->budget_limit && l->budget_spent >= l->budget_limit)
			why << tr("its budget is spent: no file is fetched over it until the window ends");
		for (int k = 0; k < COLS; k++)
			m_table->item((int)i, k)->setToolTip(fzn_plain_tip(why.join(QLatin1Char('\n'))));
	}
	m_summary->setText(legs->count ? tr("%1, %2 answering")
	                                         .arg(legs->count == 1 ? tr("1 leg") : tr("%1 legs").arg(legs->count))
	                                         .arg(answering)
	                               : tr("No legs yet: nothing has been asked of a peer."));
	delete legs;
	read_budget();
	read_metered();
	narrow(fzn_phone_layout(width()));
	return true;
}

QString fzn_leg_view::summary() const { return m_summary->text(); }

QStringList fzn_leg_view::rows() const
{
	QStringList out;

	for (int r = 0; r < m_table->rowCount(); r++) {
		QStringList cells;
		for (int k = 0; k < COLS; k++)
			if (!m_table->isColumnHidden(k))
				cells << m_table->item(r, k)->text();
		out << cells.join(QStringLiteral(" | "));
	}
	return out;
}

QString fzn_leg_view::detail(int row) const
{
	return row >= 0 && row < m_table->rowCount() ? m_table->item(row, 0)->toolTip() : QString();
}

void fzn_leg_view::narrow(bool yes)
{
	for (int k : { COL_OVER, COL_LATENCY, COL_COST, COL_BUDGET })
		m_table->setColumnHidden(k, yes);
}

void fzn_leg_view::resizeEvent(QResizeEvent *event)
{
	QWidget::resizeEvent(event);
	/* A PHONE BY SEC 1271'S LINE, or as the host pins it (sec 1560). */
	narrow(fzn_phone_layout(event->size().width()));
}
