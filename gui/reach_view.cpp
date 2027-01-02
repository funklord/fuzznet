/* How this host is reached, as a widget: gui/reach_view.h, sec 1134. */
#include "reach_view.h"
#include <qtkit/qtkit_announce.h>
#include "compact.h"
#include "count_words.h"
#include "plain_label.h"
#include "phone_layout.h"
#include "keep_place.h"
#include "size_words.h"
#include "span_words.h"
#include "combo.h"
#include <qtkit/qtkit_list.h>
#include <qtkit/qtkit_refill.h>
#include "host_names.h"

#include "rpc_ask.h"
#include "let_press.h"
#include "tab_as_read.h"

extern "C" {
#include "../local/rpc_encoding.h"
}

#include <QByteArray>
#include <QDateTime>
#include <QHBoxLayout>
#include <QCheckBox>
#include <QHeaderView>
#include <QLabel>
#include <QPushButton>
#include <QResizeEvent>
#include <QTreeWidget>
#include <QVBoxLayout>
#include <QVariant>

#include <string.h>


static QString failed_words(const fzn_gui_rpc *r)
{
	return QString::fromUtf8(fzn_gui_rpc_silent(r));
}

/* Another host's words, in caret form (sec 1126). */
static QString said(const char *text, size_t len)
{
	char shown[4u * (FZN_RPC_PEER_ADDRESS_MAX + 1u)];
	fzn_rpc_tty_escape(text, len, shown, sizeof shown);
	return QString::fromUtf8(shown);
}

/* A time on the node's clock, in seconds, as a person reads it here: the
 * time alone today, the day as well otherwise. */
static QString when(uint64_t s)
{
	if (!s)
		return QObject::tr("never");
	const QDateTime t = QDateTime::fromSecsSinceEpoch((qint64)s);
	return t.date() == QDate::currentDate() ? t.toString(QStringLiteral("HH:mm:ss"))
	                                        : t.toString(QStringLiteral("yyyy-MM-dd HH:mm"));
}

static QTreeWidget *table(QWidget *parent, const QStringList &heads, const QString &spoken)
{
	auto *t = new QTreeWidget(parent);

	t->setColumnCount(heads.size());
	t->setHeaderLabels(heads);
	t->setRootIsDecorated(false);
	t->setAccessibleName(spoken);
	t->header()->setStretchLastSection(true);
	return t;
}

/* A table's rows as "A -- B -- C", for a headless reader. */
static QStringList rows_of(const QTreeWidget *t)
{
	QStringList out;

	for (int i = 0; i < t->topLevelItemCount(); i++) {
		QStringList cells;

		for (int k = 0; k < t->columnCount(); k++)
			cells << t->topLevelItem(i)->text(k);
		out << cells.join(QStringLiteral(" -- "));
	}
	return out;
}

fzn_reach_view::fzn_reach_view(fzn_notebook_view_ask_t ask, void *ask_ctx, QWidget *parent)
    : QWidget(parent), m_rpc(new fzn_gui_rpc)
{
	/* TOLD WHEN A HOST PINS THE LAYOUT, sec 1580. */
	fzn_phone_layout_watch(this);
	fzn_gui_rpc_init(m_rpc, ask, ask_ctx);

	m_outside = fzn_plain_label(this);
	m_outside->setWordWrap(true);
	m_seen_by = table(this, { tr("Address"), tr("Reported by"), tr("When") },
	                  tr("Where other hosts see this one"));
	m_seen_by->setObjectName(QStringLiteral("reach_seen_by"));
	m_ask_outside = new QPushButton(tr("Ask again"), this);
	m_ask_outside->setAccessibleName(tr("Ask other hosts again where they see this one"));
	m_advertise = new QPushButton(tr("Advertise the selected address"), this);
	m_advertise->setObjectName(QStringLiteral("reach_advertise"));
	m_advertise->setAccessibleName(tr("Advertise the selected address as this host's"));
	m_advertise->setEnabled(false);
	m_found = table(this, { tr("Address"), tr("Host"), tr("Seen") }, tr("Hosts that answered on this network"));
	m_found->setObjectName(QStringLiteral("reach_found"));
	m_look_here = new QPushButton(tr("Look on this network"), this);
	m_relay = fzn_plain_label(this);
	m_relay->setWordWrap(true);
	m_relaying = new QCheckBox(tr("Relay for others"), this);
	m_relaying->setToolTip(tr("Let devices of yours and your contacts' that cannot reach each other directly pass "
	                          "their traffic through this one"));
	/* HOW MUCH EACH DEVICE MAY PASS, sec 1727: `relay/quota` chosen
	 * beside the tick, as a router's per-client cap is, a handful offered
	 * rather than a number of bytes to type. */
	m_allowance_row = new QWidget(this);
	m_allowance_row->setObjectName(QStringLiteral("reach_allowance_row"));
	{
		auto *row = new QHBoxLayout(m_allowance_row);
		fzn_no_margins(row);
		/* WRAPPED, so the sentence fits a 320 px screen around its chooser. */
		auto *pass = fzn_plain_label(tr("Each device may pass"), m_allowance_row);
		pass->setWordWrap(true);
		row->addWidget(pass);
		m_allowance = new fzn_combo_box(m_allowance_row);
		m_allowance->setObjectName(QStringLiteral("reach_allowance"));
		m_allowance->setAccessibleName(tr("How much each device may relay through this host"));
		row->addWidget(m_allowance);
		m_allowance_per = fzn_plain_label(m_allowance_row);
		m_allowance_per->setWordWrap(true);
		row->addWidget(m_allowance_per);
		row->addStretch(1);
	}
	m_allowance_row->hide();
	m_relayed = table(this, { tr("Peer"), tr("Used"), tr("Refused") }, tr("What each peer used of the relay"));
	m_relayed->setObjectName(QStringLiteral("reach_relayed"));
	m_activity = table(this, { tr("#"), tr("What the node did") }, tr("What this node did lately"));
	m_activity->setObjectName(QStringLiteral("reach_activity"));
	/* AN ADDRESS WHOLE, and a number no wider than it is: at their
	 * default widths "203.0.113.5:40..." was cut with the row's width
	 * free (sec 1705's pass). */
	for (QTreeWidget *t : { m_seen_by, m_found, m_activity })
		t->header()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
	m_load = fzn_plain_label(this);
	m_load->setWordWrap(true);
	m_refresh = new QPushButton(tr("Refresh"), this);
	m_status = fzn_plain_label(this);
	qtkit_announce_changes(m_status);
	m_status->setWordWrap(true);

	auto *outside_row = new QHBoxLayout;
	outside_row->addWidget(m_ask_outside);
	outside_row->addWidget(m_advertise);
	outside_row->addStretch(1);
	auto *here_row = new QHBoxLayout;
	here_row->addWidget(m_look_here);
	here_row->addWidget(m_refresh);
	here_row->addStretch(1);
	auto *col = new QVBoxLayout(this);
	col->addWidget(m_outside);
	col->addWidget(m_seen_by, 1);
	col->addLayout(outside_row);
	auto *found_label = fzn_plain_label(tr("On this network"), this);
	col->addWidget(found_label);
	col->addWidget(m_found, 1);
	col->addLayout(here_row);
	/* AN ACT's ANSWER NEAR ITS BUTTON (sec 1727's pass): the network's
	 * acts answered under them, the relay's under its row, not past two
	 * tables at the foot. */
	col->addWidget(m_status);
	col->addWidget(m_relay);
	col->addWidget(m_relaying);
	connect(m_relaying, &QCheckBox::clicked, [this](bool on) { (void)choose_relaying(on); });
	col->addWidget(m_allowance_row);
	m_relay_said = fzn_plain_label(this);
	m_relay_said->setWordWrap(true);
	m_relay_said->setObjectName(QStringLiteral("reach_relay_said"));
	col->addWidget(m_relay_said);
	connect(m_allowance, QOverload<int>::of(&QComboBox::activated), [this](int i) { (void)choose_allowance(i); });
	col->addWidget(m_relayed, 1);
	col->addWidget(m_load);
	col->addWidget(fzn_plain_label(tr("Lately"), this));
	col->addWidget(m_activity, 1);

	connect(m_ask_outside, &QPushButton::clicked, [this]() { ask_outside(); });
	connect(m_advertise, &QPushButton::clicked,
	        [this]() { advertise(m_seen_by->indexOfTopLevelItem(m_seen_by->currentItem())); });
	connect(m_seen_by, &QTreeWidget::itemSelectionChanged,
	        [this]() { fzn_let_press(m_advertise, !m_seen_by->selectedItems().isEmpty()); });
	connect(m_look_here, &QPushButton::clicked, [this]() { look_here(); });
	connect(m_refresh, &QPushButton::clicked, [this]() { refresh(); });
	m_outside->setText(tr("Where others see this host is not known yet."));
	fzn_tab_as_read(this);
}

fzn_reach_view::~fzn_reach_view() { delete m_rpc; }

/* RELAYING, chosen: on and off each written, a choice that outlives a
 * revision of the product's profile (sec 2117), and what it means said. Off
 * was a clear, which follows the default -- a product's may be on -- so a
 * person who turned relaying off had it on again after an update. */
bool fzn_reach_view::choose_relaying(bool on)
{
	const int rc = fzn_rpc_config_set(&m_rpc->c, "relay.enabled", 13, on ? "on" : "off", on ? 2 : 3, nullptr, 0,
	                                  nullptr);
	const QString why = QString::fromUtf8(m_rpc->c.error);

	(void)refresh();
	if (rc != FZN_RPC_OK) {
		m_relay_said->setText(tr("Not changed: %1").arg(why));
		return false;
	}
	/* THE RELAY's OWN LINE SAYS IT NOW; an older answer would mislead. */
	m_relay_said->clear();
	return true;
}

bool fzn_reach_view::relaying() const { return m_relaying->isChecked(); }

QString fzn_reach_view::relay_said() const { return m_relay_said->text(); }

/* ---- how much each device may relay, sec 1727 ------------------------------------- */

/* The allowances offered, in bytes; 0 is no limit, as the setting has it. */
static const uint64_t allowances[] = { 10ull << 20, 100ull << 20, 1ull << 30, 10ull << 30, 0 };

/* An allowance as a person says it: "100 MB", "No limit". */
static QString allowance_words(uint64_t bytes)
{
	if (!bytes)
		return QObject::tr("No limit");
	if (bytes % (1ull << 30) == 0)
		return QObject::tr("%1 GB").arg(bytes >> 30);
	if (bytes % (1ull << 20) == 0)
		return QObject::tr("%1 MB").arg(bytes >> 20);
	return fzn_size_words(bytes);
}

/* THE CHOOSER AS THE HOST HOLDS IT: Default with what it is today, the
 * handful, and a value set elsewhere shown as itself. */
void fzn_reach_view::read_allowance(uint64_t window_s)
{
	fzn_rpc_config_get_resp_t got;

	memset(&got, 0, sizeof got);
	m_allowance_per->setText(tr("through it %1.").arg(fzn_per_words(window_s)));
	if (fzn_rpc_config_get(&m_rpc->c, "relay.quota", 11, &got) != FZN_RPC_OK) {
		m_allowance_row->hide();
		return;
	}
	bool ok = false;
	const uint64_t now = QString::fromUtf8(got.value, (int)got.value_len).trimmed().toULongLong(&ok);
	QList<qtkit_combo_item> items;
	int at = 0;

	/* SET NOWHERE, the value read is the default; set, it is the registry's. */
	items.append({ tr("Default (%1)").arg(allowance_words(got.set_at || !ok ? 100ull << 20 : now)), QVariant() });
	for (uint64_t a : allowances)
		items.append({ allowance_words(a), QVariant((qulonglong)a) });
	if (got.set_at && ok) {
		for (at = 1; at < items.size() && items[at].data != QVariant((qulonglong)now); at++)
			;
		if (at == items.size())
			items.append({ allowance_words(now), QVariant((qulonglong)now) });
	}
	/* NOT UNDER A PERSON CHOOSING, sec 1735. */
	m_allowance_reading = true;
	(void)qtkit_fill_combo(m_allowance, items, at);
	m_allowance_reading = false;
}

QStringList fzn_reach_view::allowance_choices() const
{
	QStringList out;

	for (int i = 0; i < m_allowance->count(); i++)
		out << m_allowance->itemText(i);
	return out;
}

int fzn_reach_view::allowance_chosen() const { return m_allowance->currentIndex(); }

/* CHOSEN: an allowance set for this host; Default cleared, so a later
 * change of default reaches it and it is never written as 100 MB. */
bool fzn_reach_view::choose_allowance(int choice)
{
	if (m_allowance_reading || choice < 0 || choice >= m_allowance->count())
		return false;
	const QVariant data = m_allowance->itemData(choice);
	const QByteArray v = QByteArray::number(data.toULongLong());
	const int rc = data.isValid()
	                       ? fzn_rpc_config_set(&m_rpc->c, "relay.quota", 11, v.constData(), (size_t)v.size(),
	                                            nullptr, 0, nullptr)
	                       : fzn_rpc_config_clear(&m_rpc->c, "relay.quota", 11);
	const QString why = failed_words(m_rpc);

	(void)refresh();
	if (rc != FZN_RPC_OK) {
		m_relay_said->setText(tr("Not changed: %1").arg(why));
		return false;
	}
	m_relay_said->setText(!data.isValid() ? tr("Each device may pass the default through this host now.")
	                  : data.toULongLong() ? tr("Each device may pass %1 through this host %2 now.")
	                                                 .arg(allowance_words(data.toULongLong()))
	                                                 .arg(fzn_per_words(m_window_s))
	                                       : tr("Each device may pass as much as it likes through this host now."));
	return true;
}

bool fzn_reach_view::refresh()
{
	fzn_rpc_addr_observe_resp_t seen;
	auto *lan = new fzn_rpc_lan_discover_resp_t;
	auto *relay = new fzn_rpc_relay_status_resp_t;
	size_t i;
	bool ok = false;
	fzn_keep_answer answer(m_status);

	if (fzn_rpc_addr_observe(&m_rpc->c, 0, &seen) != FZN_RPC_OK
	    || fzn_rpc_lan_discover(&m_rpc->c, 0, lan) != FZN_RPC_OK
	    || fzn_rpc_relay_status(&m_rpc->c, relay) != FZN_RPC_OK) {
		m_status->setText(failed_words(m_rpc));
		fzn_keep_answer::said(m_status);
		ok = m_rpc->c.answered;
		delete lan;
		delete relay;
		return ok;
	}
	/* OUTSIDE: the first report's address, with how many agree on it --
	 * the node's own count (sec 1125). One report alone is a guess. */
	if (!seen.count)
		m_outside->setText(tr("No host has said where it sees this one from."));
	else if (seen.agree > 1)
		m_outside->setText(tr("Others see this host at %1 (%2 of %3 agree).")
		                           .arg(said(seen.entries[0].address, seen.entries[0].address_len))
		                           .arg(seen.agree)
		                           .arg(seen.count));
	else
		m_outside->setText(tr("One host sees this one at %1; nothing confirms it yet.")
		                           .arg(said(seen.entries[0].address, seen.entries[0].address_len)));
	/* AND WHAT IT MEANS WHEN THEY DISAGREE, sec 1228, fuzzypickles' words:
	 * the count alone said they did and not what to do about it. */
	if (seen.count > 1 && seen.agree < seen.count)
		m_outside->setText(m_outside->text() + QLatin1Char(' ')
		                   + tr("Peers disagree about this host's address, which usually means a NAT that "
		                        "maps each destination differently. A relay helps where a direct path "
		                        "will not."));
	/* THE PERSON'S PLACE IN EACH TABLE, kept across the refill (sec 1225):
	 * the report chosen, by address and reporter, so Advertise stays
	 * pressable; and where each table was scrolled to. */
	qtkit_keep_place seen_place(m_seen_by, 0, Qt::UserRole + 1), found_place(m_found), relayed_place(m_relayed),
	        activity_place(m_activity);
	/* EVERY REPORT, sec 1196, each a row a person can pick to advertise. */
	m_seen_by->clear();
	/* WHO REPORTED IT, by the name the person knows (sec 1803): 16 hex
	 * digits for a device of theirs or a contact's said nothing. */
	QStringList hosts;
	for (i = 0; i < seen.count; i++)
		hosts << said(seen.entries[i].reporter, seen.entries[i].reporter_len);
	for (i = 0; i < lan->count; i++)
		hosts << QString::fromLatin1(QByteArray((const char *)lan->entries[i].host_pubkey, 8).toHex());
	const QHash<QString, QString> names = fzn_host_names(&m_rpc->c, hosts);
	for (i = 0; i < seen.count; i++) {
		const fzn_rpc_addr_observed_entry_t &e = seen.entries[i];
		auto *row = new QTreeWidgetItem(m_seen_by,
		                                { said(e.address, e.address_len),
		                                  fzn_host_named(names, said(e.reporter, e.reporter_len)), when(e.observed_at) });

		row->setData(0, Qt::UserRole, QString::fromUtf8(e.address, (int)e.address_len));
		row->setData(0, Qt::UserRole + 1,
		             QString::fromUtf8(e.address, (int)e.address_len) + QLatin1Char('\n')
		                     + QString::fromUtf8(e.reporter, (int)e.reporter_len));
	}
	seen_place.restore();
	m_advertise->setEnabled(!m_seen_by->selectedItems().isEmpty());
	m_found->clear();
	for (i = 0; i < lan->count; i++)
		new QTreeWidgetItem(m_found,
		                    { said(lan->entries[i].address, lan->entries[i].address_len),
		                      fzn_host_named(names, QString::fromLatin1(
		                                                    QByteArray((const char *)lan->entries[i].host_pubkey, 8).toHex())),
		                      when(lan->entries[i].seen_at) });
	/* THE TICK AS THE NODE SAYS IT, never a refresh writing it. */
	m_relaying->setChecked(relay->enabled);
	/* THE RELAY: off, or on with its quota -- 0 is no limit, not none. */
	m_relay->setText(!relay->enabled ? tr("This host does not relay for others.")
	                 : relay->quota_bytes ? tr("This host relays for others, up to %1 a device %2; %3 using it now.")
	                                                .arg(fzn_size_words(relay->quota_bytes))
	                                                .arg(fzn_per_words(relay->window_s))
	                                                .arg(relay->count)
	                                      : tr("This host relays for others, with no limit; %1 using it now.")
	                                                .arg(relay->count));
	/* THE ALLOWANCE ROW WITH THE RELAY ON ONLY (sec 1705's rule: a row
	 * tied to something absent is hidden), read as the tick is. */
	m_window_s = relay->window_s;
	m_allowance_row->setVisible(relay->enabled);
	if (relay->enabled)
		read_allowance(relay->window_s);
	/* AND FOR WHOM, sec 1196: each peer's bytes this window and the times
	 * it was turned away, which the quota alone does not say. */
	m_relayed->clear();
	for (i = 0; i < relay->count; i++)
		new QTreeWidgetItem(m_relayed, { said(relay->entries[i].peer, relay->entries[i].peer_len),
		                                 /* IN UNITS, and against the quota where one is set
		                                  * (sec 1228). */
		                                 relay->quota_bytes
		                                         ? tr("%1 of %2").arg(fzn_size_words(relay->entries[i].bytes_used),
		                                                              fzn_size_words(relay->quota_bytes))
		                                         : fzn_size_words(relay->entries[i].bytes_used),
		                                 QString::number(relay->entries[i].refused) });
	m_relayed->setVisible(relay->count > 0);
	/* KEEPING UP, sec 1135: the share of each round sync takes, and
	 * fuzznet's own advice when it does not keep up. A node too old to
	 * say leaves the line empty rather than the view failed. */
	fzn_rpc_sync_load_t load;
	if (fzn_rpc_sync_load(&m_rpc->c, &load) == FZN_RPC_OK) {
		const char *advice = fzn_rpc_sync_load_advice(&load);
		/* WHICH QUEUE GROWS, sec 1228: which one decides which rule to
		 * write, and the verdict alone did not say. */
		QStringList growing;
		for (size_t q = 0; q < load.count && q < FZN_RPC_SYNC_QUEUES_MAX; q++)
			if (!strcmp(load.queues[q].trend, "growing"))
				growing << tr("%1 %2 (mean %3)")
				                   .arg(QString::fromUtf8(load.queues[q].name))
				                   .arg(load.queues[q].now)
				                   .arg(load.queues[q].mean);
		m_load->setText(advice ? tr("Not keeping up (%1% of each round): %2.")
		                                         .arg(load.load_pct)
		                                         .arg(QString::fromUtf8(advice))
		                                 + (growing.isEmpty() ? QString()
		                                                      : QLatin1Char(' ')
		                                                                + tr("Growing: %1.").arg(growing.join(QStringLiteral(", "))))
		                       : tr("Keeping up: syncing takes %1% of each round.").arg(load.load_pct));
	} else {
		m_load->clear();
	}
	/* LATELY, sec 1196: the node's own log, newest first. THE MESSAGE, NOT
	 * THE PREAMBLE -- a stored line opens "[time file:line|function
	 * category] ", so a column narrower than the line would cut exactly
	 * the part somebody came to read; the number keeps its own column so a
	 * row matches the node's log. A node keeping none hides the table
	 * rather than failing the view. */
	auto *log = new fzn_rpc_log_show_resp_t;
	m_activity->clear();
	if (fzn_rpc_log_show(&m_rpc->c, log) == FZN_RPC_OK) {
		for (i = 0; i < log->count; i++) {
			QString line = QString::fromUtf8(log->entries[i].text, (int)log->entries[i].text_len);
			const int close = line.startsWith(QLatin1Char('[')) ? line.indexOf(QStringLiteral("] ")) : -1;
			if (close > 0)
				line = line.mid(close + 2);
			new QTreeWidgetItem(m_activity, { QString::number(log->entries[i].seq), line });
		}
	}
	m_activity->setVisible(m_activity->topLevelItemCount() > 0);
	delete log;
	found_place.restore();
	relayed_place.restore();
	activity_place.restore();
	/* THE ANSWER TO THE PERSON'S LAST ACT STAYS, sec 1225 -- "Asked 3
	 * hosts", "Advertising ..." -- until they do something else; only a
	 * refresh's own failure, now past, is cleared. */
	m_status->setText(QString());
	answer.restore();
	delete lan;
	delete relay;
	return true;
}

bool fzn_reach_view::ask_outside()
{
	fzn_rpc_addr_observe_resp_t seen;
	if (fzn_rpc_addr_observe(&m_rpc->c, 1, &seen) != FZN_RPC_OK) {
		m_status->setText(failed_words(m_rpc));
		return false;
	}
	/* NOBODY ASKED is not "asked, no answer yet" (the client's own rule). */
	m_status->setText(seen.probes_sent ? tr("Asked %1; their answers come in a round.")
	                                           .arg(fzn_count_words(seen.probes_sent, "host", "hosts"))
	                                   : tr("There is no host to ask yet."));
	return seen.probes_sent > 0;
}

/* ADVERTISED AS `net/address`, HOST PORT, sec 1196: the setting a card and
 * a peer asking for this host's records carry (sec 579), written where the
 * node keeps it -- as fuzzypickles' Connection page did. The port is after
 * the last colon, so a bare IPv6 host keeps its own. */
bool fzn_reach_view::advertise(int row)
{
	QTreeWidgetItem *item = m_seen_by->topLevelItem(row);
	if (!item) {
		m_status->setText(tr("Select an address first -- one a host reported."));
		return false;
	}
	const QString address = item->data(0, Qt::UserRole).toString();
	const int colon = address.lastIndexOf(QLatin1Char(':'));
	if (colon <= 0 || colon + 1 >= address.size()) {
		m_status->setText(tr("%1 is not an address with a port.").arg(address));
		return false;
	}
	const QByteArray value = (address.left(colon) + QLatin1Char(' ') + address.mid(colon + 1)).toUtf8();
	if (fzn_rpc_config_set(&m_rpc->c, "net.address", 11u, value.constData(), (size_t)value.size(), nullptr, 0,
	                       nullptr)
	    != FZN_RPC_OK) {
		m_status->setText(tr("%1 was refused: %2").arg(address, failed_words(m_rpc)));
		return false;
	}
	m_status->setText(tr("Advertising %1 -- hosts asking for this one's records see it.").arg(address));
	return true;
}

bool fzn_reach_view::look_here()
{
	auto *lan = new fzn_rpc_lan_discover_resp_t;
	if (fzn_rpc_lan_discover(&m_rpc->c, 1, lan) != FZN_RPC_OK) {
		m_status->setText(failed_words(m_rpc));
		delete lan;
		return false;
	}
	const bool probed = lan->probed;
	m_status->setText(probed ? tr("Asked on this network; hosts that answer are listed above.")
	                         : tr("Nothing could be asked on this network."));
	delete lan;
	return probed;
}

/* A PHONE'S WIDTH, sec 1196: who reported an address, when a host was seen
 * and how often a peer was refused go; what each row is stays. */
void fzn_reach_view::narrow(bool yes)
{
	m_seen_by->setColumnHidden(1, yes);
	m_found->setColumnHidden(2, yes);
	m_relayed->setColumnHidden(2, yes);
}

void fzn_reach_view::resizeEvent(QResizeEvent *event)
{
	QWidget::resizeEvent(event);
	/* A PHONE BY SEC 1271'S LINE, or as the host pins it (sec 1560). */
	narrow(fzn_phone_layout(event->size().width()));
}

QString fzn_reach_view::outside() const { return m_outside->text(); }

QStringList fzn_reach_view::seen_by() const { return rows_of(m_seen_by); }

QStringList fzn_reach_view::found() const { return rows_of(m_found); }

QString fzn_reach_view::relay() const { return m_relay->text(); }

QStringList fzn_reach_view::relayed() const { return rows_of(m_relayed); }

QStringList fzn_reach_view::activity() const { return rows_of(m_activity); }

QString fzn_reach_view::keeping_up() const { return m_load->text(); }

QString fzn_reach_view::status() const { return m_status->text(); }
