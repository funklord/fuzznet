/* The estate's machines and their peers: gui/estate_tree.h, sec 1820. */
#include "estate_tree.h"
#include "answer_near.h"
#include "choose_accessible.h"
#include "count_words.h"
#include "menu_exec.h"
#include "phone_layout.h"
#include "plain_label.h"
#include "span_words.h"

#include "rpc_ask.h"
extern "C" {
#include "../local/escape.h" /* a C header without its own guard */
}

#include <QBrush>
#include <QDateTime>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLocale>
#include <QMenu>
#include <QPalette>
#include <QPushButton>
#include <QSignalBlocker>
#include <QTreeWidget>
#include <QVBoxLayout>

#include <string.h>

/* ---- the rows, through the node ----------------------------------------- */

/* `get setting host=KEY KEY`: the value, or empty for none. */
static QString setting_of(fzn_rpc_t *c, const QString &peer, const char *key)
{
	const QByteArray arg = QStringLiteral("setting host=%1 %2").arg(peer, QLatin1String(key)).toLatin1();
	const char *rest = nullptr;
	size_t rest_len = 0;

	if (fzn_rpc_node(c, "get", arg.constData(), (size_t)arg.size(), &rest, &rest_len) != FZN_RPC_OK || !rest)
		return QString();
	const char *space = (const char *)memchr(rest, ' ', rest_len);
	if (!space || (rest_len == 6 && !memcmp(rest, "absent", 6)))
		return QString();
	char out[512];
	size_t len = 0;
	const size_t at = (size_t)(space + 1 - rest);
	if (!fzn_unescape((const uint8_t *)space + 1, rest_len - at, (uint8_t *)out, sizeof out, &len))
		return QString();
	return QString::fromUtf8(out, (int)len);
}

static void alarm_count(void *ctx, const fzn_rpc_alarm_t *a)
{
	auto *by = static_cast<QHash<QString, QPair<int, QString>> *>(ctx);
	static const char *const ORDER[] = { "critical", "error", "warning", "note" };
	QPair<int, QString> &p = (*by)[QString::fromLatin1(a->host)];
	p.first++;
	for (const char *w : ORDER) {
		if (p.second == QLatin1String(w))
			break;
		if (!strcmp(a->level, w)) {
			p.second = QString::fromLatin1(w);
			break;
		}
	}
}

QList<fzn_estate_row> fzn_estate_rows(fzn_rpc_t *c, bool *answered)
{
	QList<fzn_estate_row> rows;
	const char *rest = nullptr;
	size_t rest_len = 0;
	QString self;

	*answered = false;
	if (fzn_rpc_node(c, "get", "identity", 8, &rest, &rest_len) != FZN_RPC_OK || rest_len < 64)
		return rows;
	self = QString::fromLatin1(rest, 64).toLower();
	*answered = true;
	auto *sib = new fzn_rpc_sibling_list_resp_t;
	memset(sib, 0, sizeof(*sib));
	QStringList keys{ self };
	QHash<QString, fzn_rpc_sibling_entry_t> entry;
	if (fzn_rpc_sibling_list(c, sib) == FZN_RPC_OK)
		for (size_t i = 0; i < sib->count; i++) {
			const QString k = QString::fromLatin1(QByteArray((const char *)sib->entries[i].host_pubkey, 32).toHex());
			if (k == self)
				continue;
			keys.append(k);
			entry.insert(k, sib->entries[i]);
		}
	delete sib;
	QHash<QString, QString> machine_of;
	fzn_rpc_machine_t machines[256];
	size_t n_machines = 0;
	if (fzn_rpc_machines(c, machines, 256, &n_machines) == FZN_RPC_OK)
		for (size_t i = 0; i < n_machines; i++)
			machine_of.insert(QString::fromLatin1(QByteArray((const char *)machines[i].host, 32).toHex()),
			                  QString::fromLatin1(machines[i].machine));
	QHash<QString, QPair<int, QString>> alarms;
	(void)fzn_rpc_alarm_list(c, alarm_count, &alarms);
	for (const QString &k : keys) {
		fzn_estate_row r;
		fzn_rpc_hostup_state_t st;
		const QByteArray k16 = k.left(16).toLatin1();

		r.peer = k;
		r.self = k == self;
		r.machine = machine_of.value(k);
		r.name = setting_of(c, k, "host/name");
		r.program = setting_of(c, k, "host/program");
		r.idle_off_s = setting_of(c, k, "host/idle-off").toLongLong();
		r.wakeable = !setting_of(c, k, "host/wake").isEmpty();
		r.unlinked = entry.contains(k) && entry.value(k).unlinked;
		if (entry.contains(k) && entry.value(k).address_len)
			r.address = QString::fromUtf8(entry.value(k).address, (int)entry.value(k).address_len);
		r.heard_s = r.self ? 0 : -1;
		r.holds = 0;
		r.held_until = 0;
		memset(&st, 0, sizeof st);
		if (fzn_rpc_hostup_get(c, k16.constData(), &st) == FZN_RPC_OK) {
			if (st.heard_known)
				r.heard_s = (qint64)st.heard_s;
			if (st.held) {
				r.holds = (int)st.count;
				r.held_until = (qint64)st.until_s;
			}
		}
		r.alarms = alarms.value(k.left(16)).first;
		r.worst = alarms.value(k.left(16)).second;
		rows.append(r);
	}
	return rows;
}

/* ---- the widget -------------------------------------------------------- */

fzn_estate_tree::fzn_estate_tree(fzn_notebook_view_ask_t ask, void *ask_ctx, QWidget *parent)
    : QWidget(parent), m_rpc(new fzn_gui_rpc)
{
	fzn_phone_layout_watch(this);
	fzn_gui_rpc_init(m_rpc, ask, ask_ctx);
	m_machines = new QPushButton(tr("Machines"), this);
	m_peers = new QPushButton(tr("Peers"), this);
	m_machines->setCheckable(true);
	m_peers->setCheckable(true);
	m_machines->setChecked(true);
	m_tree = new QTreeWidget(this);
	m_tree->setAccessibleName(tr("The estate's machines and their peers"));
	m_tree->setContextMenuPolicy(Qt::CustomContextMenu);
	m_tree->setSelectionMode(QAbstractItemView::SingleSelection);
	m_tree->header()->setStretchLastSection(true);
	m_status = fzn_plain_label(this);
	m_status->setWordWrap(true);
	auto *way = new QHBoxLayout;
	way->addWidget(m_machines);
	way->addWidget(m_peers);
	way->addStretch(1);
	auto *col = new QVBoxLayout(this);
	col->addLayout(way);
	col->addWidget(m_tree, 1);
	col->addWidget(m_status);
	connect(m_machines, &QPushButton::clicked, [this]() { show_peers(false); });
	connect(m_peers, &QPushButton::clicked, [this]() { show_peers(true); });
	connect(m_tree, &QTreeWidget::currentItemChanged, [this](QTreeWidgetItem *now, QTreeWidgetItem *) {
		m_chosen_machine = now ? now->data(0, Qt::UserRole).toString() : QString();
		m_chosen_peer = now ? now->data(0, Qt::UserRole + 1).toString() : QString();
		if (m_on_chosen)
			m_on_chosen(m_chosen_machine, m_chosen_peer);
	});
	fzn_choose_on_accessible_select(m_tree, nullptr);
	connect(m_tree, &QTreeWidget::customContextMenuRequested, [this](const QPoint &at) {
		if (!m_tree->itemAt(at))
			return;
		QMenu menu(this);
		/* BUILT IN: the two a person needs of any machine (sec 1815). */
		QAction *up = menu.addAction(tr("Keep it up for an hour"));
		QAction *go = menu.addAction(tr("Let it go"));
		QList<QAction *> theirs;
		if (!m_actions.isEmpty())
			menu.addSeparator();
		for (const auto &a : m_actions)
			theirs.append(menu.addAction(a.first));
		QAction *picked = fzn_menu_exec(&menu, m_tree, m_tree->viewport()->mapToGlobal(at));
		if (picked == up)
			keep_up(3600);
		else if (picked == go)
			let_go();
		for (int i = 0; i < theirs.size(); i++)
			if (picked == theirs[i])
				m_actions[i].second(m_chosen_machine, m_chosen_peer);
	});
	fzn_answer_near(this, m_status);
	rebuild();
}

fzn_estate_tree::~fzn_estate_tree() { delete m_rpc; }

bool fzn_estate_tree::refresh()
{
	bool answered = false;
	const QList<fzn_estate_row> rows = fzn_estate_rows(&m_rpc->c, &answered);
	if (!answered) {
		m_status->setText(QString::fromUtf8(fzn_gui_rpc_silent(m_rpc)));
		return false;
	}
	set_rows(rows);
	return true;
}

void fzn_estate_tree::set_rows(const QList<fzn_estate_row> &rows)
{
	m_rows = rows;
	rebuild();
}

void fzn_estate_tree::show_peers(bool peers)
{
	m_peer_view = peers;
	m_machines->setChecked(!peers);
	m_peers->setChecked(peers);
	rebuild();
}

void fzn_estate_tree::show_program(const QString &program)
{
	m_program = program;
	rebuild();
}

void fzn_estate_tree::set_allow_all(bool allow)
{
	m_allow_all = allow;
	rebuild();
}

int fzn_estate_tree::add_column(const QString &title)
{
	m_columns.append(title);
	rebuild();
	return m_columns.size() - 1;
}

void fzn_estate_tree::set_cell(const QString &machine_or_peer, int column, const QString &text, int severity)
{
	m_cells[machine_or_peer.toLower()][column] = qMakePair(text, severity);
	rebuild();
}

void fzn_estate_tree::on_chosen(std::function<void(const QString &, const QString &)> chosen)
{
	m_on_chosen = std::move(chosen);
}

void fzn_estate_tree::add_action(const QString &text, std::function<void(const QString &, const QString &)> act)
{
	m_actions.append(qMakePair(text, std::move(act)));
}

QString fzn_estate_tree::machine_key(const fzn_estate_row &r) const
{
	/* A PEER NAMING NO MACHINE is a machine of its own. */
	return r.machine.isEmpty() ? r.peer.left(16) : r.machine;
}

/* HEARD IN WORDS: heard, silent, never heard -- three, not a number alone. */
static QString heard_words(qint64 heard_s)
{
	if (heard_s < 0)
		return QObject::tr("never heard");
	if (heard_s < 180)
		return QObject::tr("heard");
	return QObject::tr("silent %1").arg(fzn_span_words((uint32_t)qMin<qint64>(heard_s, 0xffffffff)));
}

QString fzn_estate_tree::machine_state(const QList<fzn_estate_row> &peers) const
{
	qint64 heard = -1, idle = 0, until = 0;
	int holds = 0;
	bool self = false;
	for (const fzn_estate_row &r : peers) {
		if (r.heard_s >= 0 && (heard < 0 || r.heard_s < heard))
			heard = r.heard_s;
		if (r.idle_off_s > idle)
			idle = r.idle_off_s;
		holds += r.holds;
		if (r.held_until > until)
			until = r.held_until;
		self = self || r.self;
	}
	QStringList said;
	if (self)
		said.append(tr("this machine"));
	else if (holds && (heard < 0 || heard >= 180))
		said.append(tr("waking"));
	else
		said.append(heard_words(heard));
	if (holds)
		said.append(tr("held by %1 until %2")
		                    .arg(QString::number(holds), QLocale().toString(QDateTime::fromSecsSinceEpoch(until),
		                                                                    QLocale::ShortFormat)));
	if (idle)
		said.append(tr("may switch itself off after %1 idle").arg(fzn_span_words((uint32_t)idle)));
	return said.join(QStringLiteral(", "));
}

static QString severity_word(int severity)
{
	return severity >= 3 ? QObject::tr("Error: ") : severity == 2 ? QObject::tr("Warning: ")
	                                               : severity == 1 ? QObject::tr("Note: ")
	                                                               : QString();
}

static QString alarms_words(int n, const QString &worst)
{
	if (!n)
		return QString();
	return QObject::tr("%1, the worst %2").arg(fzn_count_words(n, "alarm", "alarms"), worst);
}

void fzn_estate_tree::rebuild()
{
	QStringList headers{ tr("Name"), m_peer_view ? tr("Heard") : tr("State"), tr("Alarms") };
	if (m_peer_view)
		headers << tr("Machine") << tr("Program") << tr("Reached at");
	const int first_own = headers.size();
	headers << m_columns;
	/* THE CHOSEN KEPT across the refill: clearing would report no item chosen,
	 * and forget it. */
	{
		const QSignalBlocker quiet(m_tree);
		m_tree->clear();
	}
	m_tree->setColumnCount(headers.size());
	m_tree->setHeaderLabels(headers);
	m_tree->setRootIsDecorated(!m_peer_view);
	const QBrush grey = palette().brush(QPalette::Disabled, QPalette::Text);
	auto own_cells = [&](QTreeWidgetItem *it, const QString &key) {
		const auto cells = m_cells.value(key.toLower());
		for (auto c = cells.constBegin(); c != cells.constEnd(); ++c)
			if (first_own + c.key() < headers.size())
				it->setText(first_own + c.key(), severity_word(c.value().second) + c.value().first);
	};
	auto peer_name = [](const fzn_estate_row &r) {
		QString n = r.name.isEmpty() ? QObject::tr("a peer %1").arg(r.peer.left(8)) : r.name;
		if (!r.program.isEmpty())
			n += QStringLiteral(" (%1)").arg(r.program);
		if (r.self)
			n += QObject::tr(", this one");
		if (r.unlinked)
			n += QObject::tr(", unlinked");
		return n;
	};
	if (m_allow_all) {
		auto *all = new QTreeWidgetItem(m_tree, QStringList{ tr("All machines") });
		all->setData(0, Qt::UserRole, QString());
		all->setData(0, Qt::UserRole + 1, QString());
	}
	if (m_peer_view) {
		for (const fzn_estate_row &r : m_rows) {
			if (!m_program.isEmpty() && r.program != m_program)
				continue;
			auto *it = new QTreeWidgetItem(m_tree, QStringList{ peer_name(r), r.self ? tr("this one") : heard_words(r.heard_s),
			                                                    alarms_words(r.alarms, r.worst), machine_key(r),
			                                                    r.program, r.address });
			it->setData(0, Qt::UserRole, machine_key(r));
			it->setData(0, Qt::UserRole + 1, r.peer);
			own_cells(it, r.peer);
		}
	} else {
		QStringList order;
		QHash<QString, QList<fzn_estate_row>> by;
		for (const fzn_estate_row &r : m_rows) {
			const QString m = machine_key(r);
			if (!by.contains(m))
				order.append(m);
			by[m].append(r);
		}
		for (const QString &m : order) {
			const QList<fzn_estate_row> &peers = by[m];
			bool any_of_program = m_program.isEmpty();
			int alarms = 0;
			QString worst, name;
			for (const fzn_estate_row &r : peers) {
				any_of_program = any_of_program || r.program == m_program;
				alarms += r.alarms;
				if (!r.worst.isEmpty() && (worst.isEmpty() || r.worst < worst))
					worst = r.worst; /* critical < error < note < warning: good enough for one word */
				if (name.isEmpty() && !r.name.isEmpty())
					name = r.name;
			}
			/* A MACHINE RUNNING NONE OF THE PROGRAM'S PEERS is left out. */
			if (!any_of_program)
				continue;
			auto *top = new QTreeWidgetItem(m_tree, QStringList{ name.isEmpty() ? tr("a machine %1").arg(m.left(8)) : name,
			                                                     machine_state(peers), alarms_words(alarms, worst) });
			top->setData(0, Qt::UserRole, m);
			top->setData(0, Qt::UserRole + 1, QString());
			own_cells(top, m);
			for (const fzn_estate_row &r : peers) {
				auto *it = new QTreeWidgetItem(top, QStringList{ peer_name(r), r.self ? tr("this one") : heard_words(r.heard_s),
				                                                 alarms_words(r.alarms, r.worst) });
				it->setData(0, Qt::UserRole, m);
				it->setData(0, Qt::UserRole + 1, r.peer);
				own_cells(it, r.peer);
				/* ANOTHER PROGRAM'S PEER, greyed under its machine. */
				if (!m_program.isEmpty() && r.program != m_program)
					for (int c = 0; c < headers.size(); c++)
						it->setForeground(c, grey);
			}
			top->setExpanded(true);
		}
	}
	for (int c = 0; c + 1 < headers.size(); c++)
		m_tree->resizeColumnToContents(c);
	if (m_rows.isEmpty())
		m_status->setText(tr("No machine known yet."));
	else {
		int n_machines = 0;
		QStringList seen;
		for (const fzn_estate_row &r : m_rows)
			if (!seen.contains(machine_key(r))) {
				seen.append(machine_key(r));
				n_machines++;
			}
		m_status->setText(tr("%1 with %2.").arg(fzn_count_words(n_machines, "machine", "machines"),
		                                        fzn_count_words(m_rows.size(), "peer", "peers")));
	}
	if (!m_chosen_machine.isEmpty() || !m_chosen_peer.isEmpty())
		choose(m_chosen_peer.isEmpty() ? m_chosen_machine : m_chosen_peer);
}

void fzn_estate_tree::choose(const QString &machine_or_peer)
{
	const QString want = machine_or_peer.toLower();
	QTreeWidgetItemIterator it(m_tree);
	for (; *it; ++it) {
		const QString m = (*it)->data(0, Qt::UserRole).toString(), p = (*it)->data(0, Qt::UserRole + 1).toString();
		if ((!p.isEmpty() && p == want) || (p.isEmpty() && !m.isEmpty() && m == want)) {
			m_tree->setCurrentItem(*it);
			return;
		}
	}
}

/* THE PEER A HOLD NAMES for the chosen: the chosen peer, or a machine's first. */
QString fzn_estate_tree::chosen_target() const
{
	if (!m_chosen_peer.isEmpty())
		return m_chosen_peer.left(16);
	for (const fzn_estate_row &r : m_rows)
		if (machine_key(r) == m_chosen_machine)
			return r.peer.left(16);
	return QString();
}

bool fzn_estate_tree::keep_up(qint64 seconds)
{
	const QByteArray target = chosen_target().toLatin1();
	if (target.isEmpty() || seconds <= 0)
		return false;
	if (fzn_rpc_hostup_add(&m_rpc->c, target.constData(), "kept-up", (uint64_t)seconds, 0, 0) != FZN_RPC_OK) {
		m_status->setText(tr("Not held: %1").arg(QString::fromUtf8(fzn_gui_rpc_silent(m_rpc))));
		return false;
	}
	refresh();
	m_status->setText(tr("Held up for %1; it is woken if it is off.").arg(fzn_span_words((uint32_t)seconds)));
	return true;
}

bool fzn_estate_tree::let_go()
{
	const QByteArray target = chosen_target().toLatin1();
	if (target.isEmpty())
		return false;
	if (fzn_rpc_hostup_remove(&m_rpc->c, target.constData(), "kept-up", nullptr) != FZN_RPC_OK) {
		m_status->setText(tr("Not let go: %1").arg(QString::fromUtf8(fzn_gui_rpc_silent(m_rpc))));
		return false;
	}
	refresh();
	m_status->setText(tr("Let go. It may switch itself off once nothing holds it."));
	return true;
}

QStringList fzn_estate_tree::lines() const
{
	QStringList out;
	std::function<void(QTreeWidgetItem *, int)> walk = [&](QTreeWidgetItem *it, int depth) {
		QStringList cells;
		for (int c = 0; c < m_tree->columnCount() && c < 3; c++)
			cells.append(it->text(c));
		out.append(QString(depth * 2, QLatin1Char(' ')) + cells.join(QStringLiteral(" | ")));
		for (int i = 0; i < it->childCount(); i++)
			walk(it->child(i), depth + 1);
	};
	for (int i = 0; i < m_tree->topLevelItemCount(); i++)
		walk(m_tree->topLevelItem(i), 0);
	return out;
}

QString fzn_estate_tree::status() const { return m_status->text(); }
