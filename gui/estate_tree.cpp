/* The estate's machines and their peers: gui/estate_tree.h, sec 1820. */
#include "estate_tree.h"
#include "keep_place.h"
#include "announce.h"
#include "contrast.h"
#include "choose_accessible.h"
#include "count_words.h"
#include "menu_exec.h"
#include "phone_layout.h"
#include "plain_label.h"
#include "span_words.h"

#include "rpc_ask.h"

#include <QBrush>
#include <QUrl>
#include <QLineEdit>
#include <QTimer>
#include <QMouseEvent>
#include <QApplication>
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

#include <vector>

/* ---- the rows, through the node ----------------------------------------- */

/* THE C ROWS (local/estate.h), as many as the node names, as the tree's. */
QList<fzn_estate_row> fzn_estate_rows(fzn_rpc_t *c, bool *answered)
{
	QList<fzn_estate_row> rows;
	std::vector<fzn_rpc_estate_row_t> got(16);
	size_t n = 0;
	int rc;

	while ((rc = fzn_rpc_estate_rows(c, got.data(), got.size(), &n)) == FZN_RPC_ERR_BUFFER_TOO_SMALL)
		got.resize(n);
	*answered = rc == FZN_RPC_OK;
	if (rc != FZN_RPC_OK)
		return rows;
	for (size_t i = 0; i < n; i++)
		rows.append(fzn_estate_row_of(got[i]));
	return rows;
}

fzn_estate_row fzn_estate_row_of(const fzn_rpc_estate_row_t &g)
{
	fzn_estate_row r;

	r.machine = QString::fromLatin1(g.machine);
	r.peer = QString::fromLatin1(g.peer);
	r.name = QString::fromUtf8(g.name);
	r.program = QString::fromUtf8(g.program);
	r.address = QString::fromUtf8(g.address);
	r.heard_s = (qint64)g.heard_s;
	r.self = g.self != 0;
	r.unlinked = g.unlinked != 0;
	r.holds = (int)g.holds;
	r.held_until = (qint64)g.held_until;
	r.idle_off_s = (qint64)g.idle_off_s;
	r.wakeable = g.wakeable != 0;
	r.alarms = (int)g.alarms;
	r.worst = QString::fromLatin1(g.worst);
	r.lost = g.lost != 0;
	return r;
}

/* ---- the widget -------------------------------------------------------- */

fzn_estate_tree::fzn_estate_tree(fzn_notebook_view_ask_t ask, void *ask_ctx, QWidget *parent)
    : QWidget(parent), m_rpc(new fzn_gui_rpc), m_can_ask(ask != nullptr)
{
	fzn_phone_layout_watch(this);
	fzn_gui_rpc_init(m_rpc, ask, ask_ctx);
	/* BUILT IN, sec 1946: what hostup acts on, as fuzznet keeps it (sec 1815). */
	fzn_estate_setting idle, wake;

	idle.key = QStringLiteral("host/idle-off");
	idle.label = tr("Switches itself off when nothing holds it for");
	idle.values = QStringList() << QString() << QStringLiteral("600") << QStringLiteral("1800") << QStringLiteral("3600")
	                            << QStringLiteral("14400");
	idle.words = QStringList() << tr("never") << tr("10 minutes") << tr("30 minutes") << tr("an hour") << tr("4 hours");
	m_settings.append(idle);
	wake.key = QStringLiteral("host/wake");
	wake.label = tr("Is woken by (lan MAC [ADDRESS], or object NAME)");
	m_settings.append(wake);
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
	fzn_announce_changes(m_status);
	m_status->setWordWrap(true);
	auto *way = new QHBoxLayout;
	way->addWidget(m_machines);
	way->addWidget(m_peers);
	way->addStretch(1);
	m_alone = fzn_plain_label(this);
	m_alone->setWordWrap(true);
	m_alone->hide();
	m_alone_put = new QPushButton(this);
	m_alone_put->hide();
	connect(m_alone_put, &QPushButton::clicked, [this]() { (void)put_in_charge(); });
	auto *col = new QVBoxLayout(this);
	col->addLayout(way);
	col->addWidget(m_tree, 1);
	col->addWidget(m_alone);
	col->addWidget(m_alone_put, 0, Qt::AlignLeft);
	col->addWidget(m_status);
	/* WORDS TYPED FOR A SETTING, sec 1946, here and not in a dialog of Qt's: a second window
	 * aborts an Android app under TalkBack, as the style gate says. Enter sets it. */
	m_edit = new QLineEdit(this);
	/* NEVER NAMELESS, though hidden until a setting is typed: TalkBack reads every input by its
	 * name (fuzzypickles, 20261223T1420Z). The setting's label stands for it once shown. */
	m_edit->setObjectName(QStringLiteral("estate_setting_words"));
	m_edit->setAccessibleName(tr("A machine setting's words"));
	m_edit->hide();
	col->addWidget(m_edit);
	connect(m_edit, &QLineEdit::returnPressed, this, [this]() {
		m_edit->hide();
		(void)set_setting(m_edit_key, m_edit->text().trimmed());
	});
	connect(m_machines, &QPushButton::clicked, [this]() { show_peers(false); });
	connect(m_peers, &QPushButton::clicked, [this]() { show_peers(true); });
	connect(m_tree, &QTreeWidget::currentItemChanged, [this](QTreeWidgetItem *now, QTreeWidgetItem *) {
		m_chosen_machine = now ? now->data(0, Qt::UserRole).toString() : QString();
		m_chosen_peer = now ? now->data(0, Qt::UserRole + 1).toString() : QString();
		if (m_on_chosen)
			m_on_chosen(m_chosen_machine, m_chosen_peer);
	});
	fzn_choose_on_accessible_select(m_tree, nullptr);
	connect(m_tree, &QTreeWidget::customContextMenuRequested, [this](const QPoint &at) { open_menu(at); });
	/* A PRESS HELD (sec 1541): a phone's long press sends no context-menu
	 * request (fuzzypickles, inbox 20261214T0125Z: on a phone none of the
	 * four acts could be reached), so a press held FZN_ESTATE_HOLD_MS without
	 * moving opens the same menu where it began. */
	m_hold = new QTimer(this);
	m_hold->setSingleShot(true);
	m_hold->setInterval(FZN_ESTATE_HOLD_MS);
	connect(m_hold, &QTimer::timeout, [this]() { open_menu(m_hold_at); });
	m_tree->viewport()->installEventFilter(this);
	/* THE LINE STAYS UNDER THE LIST, where other views move theirs to the button
	 * pressed (answer_near.h): moved above it, every row was one lower and the next
	 * click hit another machine (diskcfgd, inbox 20261215T1600Z). Nothing here is
	 * answered but by the menu, which is in the list. */
	rebuild();
}

fzn_estate_tree::~fzn_estate_tree() { delete m_rpc; }

void fzn_estate_tree::open_menu(const QPoint &at)
{
	if (!m_tree->itemAt(at))
		return;
	/* THE ROW PRESSED is the one acted on. */
	m_tree->setCurrentItem(m_tree->itemAt(at));
	QMenu menu(this);
	/* BUILT IN: the two a person needs of any machine (sec 1815) -- where
	 * the tree can ask a node; one fed rows with no ask could only fail
	 * them (raidcfgd, inbox 20261213T1800Z), and its program adds its own. */
	/* THE PLAIN SWITCH first (sec 1827): on until turned off; off once
	 * nothing else holds it. */
	QAction *on = m_can_ask ? menu.addAction(tr("Turn on")) : nullptr;
	QAction *off = m_can_ask ? menu.addAction(tr("Turn off")) : nullptr;
	QAction *up = m_can_ask ? menu.addAction(tr("Keep it up for an hour")) : nullptr;
	QAction *go = m_can_ask ? menu.addAction(tr("Let it go")) : nullptr;
	/* GONE, OR BACK (sec 1831): never this machine, which is in hand. */
	const fzn_estate_row *row = m_can_ask ? chosen_row() : nullptr;
	QAction *lost = row && !row->self ? menu.addAction(row->lost ? tr("It was found") : tr("Lost or stolen..."))
	                                  : nullptr;
	QAction *out = row && row->lost ? menu.addAction(tr("It will not turn up...")) : nullptr;
	/* SETTINGS, sec 1946: each with its values, the one standing ticked, or words to type. */
	QList<QPair<QAction *, QPair<int, QString>>> set_to;
	if (m_can_ask && !m_settings.isEmpty()) {
		QMenu *settings = menu.addMenu(tr("Settings"));

		for (int i = 0; i < m_settings.size(); i++) {
			const fzn_estate_setting &s = m_settings[i];
			const QString now = setting(s.key);
			QMenu *one = settings->addMenu(s.label);

			for (int v = 0; v < s.values.size(); v++) {
				QAction *a = one->addAction(v < s.words.size() ? s.words[v] : s.values[v]);

				a->setCheckable(true);
				a->setChecked(now == s.values[v]);
				set_to.append({ a, { i, s.values[v] } });
			}
			if (s.values.isEmpty()) {
				QAction *a = one->addAction(now.isEmpty() ? tr("Set...") : tr("Change (now %1)...").arg(now));

				set_to.append({ a, { i, QString() } });
				if (!now.isEmpty())
					set_to.append({ one->addAction(tr("Take it away")), { i, QStringLiteral("\x01") } });
			}
		}
	}
	QList<QAction *> theirs;
	if (m_can_ask && !m_actions.isEmpty())
		menu.addSeparator();
	for (int i = 0; i < m_actions.size(); i++) {
		QAction *a = menu.addAction(m_actions[i].first);

		/* GREYED WHERE ITS PROGRAM DOES NOT RUN, said in its words to a reader. */
		if (!runs_here(m_action_where.value(i))) {
			a->setEnabled(false);
			a->setToolTip(tr("%1 does not run on this machine").arg(m_action_where.value(i)));
		}
		theirs.append(a);
	}
	QAction *picked = fzn_menu_exec(&menu, m_tree, m_tree->viewport()->mapToGlobal(at));
	for (const auto &t : set_to)
		if (picked && picked == t.first) {
			const fzn_estate_setting &s = m_settings[t.second.first];

			if (t.second.second == QStringLiteral("\x01")) {
				(void)set_setting(s.key, QString());
			} else if (s.values.isEmpty()) {
				m_edit_key = s.key;
				m_edit->setAccessibleName(s.label);
				m_edit->setPlaceholderText(s.label);
				m_edit->setText(setting(s.key));
				m_edit->show();
				m_edit->setFocus();
				m_status->setText(tr("%1: type it, and press Enter.").arg(s.label));
			} else {
				(void)set_setting(s.key, t.second.second);
			}
			return;
		}
	if (picked && picked == on)
		turn(true);
	else if (picked && picked == off)
		turn(false);
	else if (picked && picked == up)
		keep_up(3600);
	else if (picked && picked == go)
		let_go();
	else if (picked && picked == lost) {
		/* READ AGAIN: the menu ran the event loop, and a refresh in it
		 * made the rows anew. */
		row = chosen_row();
		if (row && row->lost)
			mark_found();
		else if (row)
			ask_lost(at);
	} else if (picked && picked == out) {
		ask_out(at);
	}
	for (int i = 0; i < theirs.size(); i++)
		if (picked == theirs[i])
			m_actions[i].second(m_chosen_machine, m_chosen_peer);
}

/* WHEN IT WAS LAST IN HAND, as a second menu: the answer is the line between
 * what its owner did and what may be a thief's, and picking one is the going
 * ahead -- nothing is marked by the first press. A menu, so a phone's host
 * shows it as it shows every other (menu_exec.h). */
void fzn_estate_tree::ask_lost(const QPoint &at)
{
	QMenu menu(this);
	const struct {
		QString words;
		qint64 ago_s;
		bool nothing;
	} choices[] = {
		{ tr("Lost just now: keep what it did"), 0, false },
		{ tr("Out of my hands for an hour"), 3600, false },
		{ tr("Out of my hands for a day"), 86400, false },
		{ tr("Out of my hands for a week"), 7 * 86400, false },
		{ tr("Out of my hands for a month"), 30 * 86400, false },
		{ tr("I do not know: keep nothing it did"), 0, true },
	};
	QList<QAction *> offered;

	const fzn_estate_row *row = chosen_row();

	m_status->setText(row && m_way_out.contains(row->peer)
	                          ? tr("Since when was it out of your hands? Choose Lost just now: it put this device in charge "
	                               "after it was lost, and an earlier time would undo that too.")
	                          : tr("Since when was it out of your hands? What it did since then is undone on this device."));
	for (const auto &c : choices)
		offered.append(menu.addAction(c.words));
	QAction *picked = fzn_menu_exec(&menu, m_tree, m_tree->viewport()->mapToGlobal(at));
	for (int i = 0; i < offered.size(); i++)
		if (picked && picked == offered[i]) {
			mark_lost(choices[i].ago_s, choices[i].nothing);
			return;
		}
	m_status->setText(tr("Not marked: nothing changed."));
}

/* FOR GOOD, so asked: a key taken out never comes back, whoever has it. */
void fzn_estate_tree::ask_out(const QPoint &at)
{
	QMenu menu(this);

	/* NOT ASKED WHERE IT COULD ONLY BE REFUSED: said instead where it can be done, or how. */
	bool acting = false, known = false;
	const QSet<QString> in_charge = device_keys(&acting, &known);
	if (known && !acting) {
		m_status->setText(in_charge.isEmpty() ? no_one_left_words()
		                                 : tr("This device is not in charge: take it out for all your devices on one that "
		                                      "is. Until then it is refused on this device and no other."));
		return;
	}

	m_status->setText(tr("Take it out for all your devices? None of them lets it in again, and what it did since it was lost "
	                     "is undone on each. If it turns up after all, it joins as a new device."));
	QAction *yes = menu.addAction(tr("Take it out for good"));
	/* AND WHERE IT WAS IN CHARGE, with one more loss from being locked out: the lower k
	 * offered with the change, never after it (sec 1937). */
	const unsigned lower = lower_offered();
	QAction *and_lower = lower ? menu.addAction(tr("Take it out, and let %n device(s) be enough from then on", nullptr, (int)lower))
	                           : nullptr;
	if (lower)
		m_status->setText(m_status->text() + QLatin1Char(' ')
		                  + tr("It is in charge: without it, losing one more of your devices would leave none able to "
		                       "change who is, unless fewer are enough."));
	(void)menu.addAction(tr("Not now"));
	QAction *picked = fzn_menu_exec(&menu, m_tree, m_tree->viewport()->mapToGlobal(at));
	if (picked && picked == yes)
		(void)take_out();
	else if (picked && picked == and_lower)
		(void)take_out(lower);
	else
		m_status->setText(tr("Not taken out: it is refused on this device and no other."));
}

/* THE HELD PRESS: begun by a left press on a row, let go by a release, a move
 * past the drag distance or the pointer leaving. */
bool fzn_estate_tree::eventFilter(QObject *watched, QEvent *event)
{
	if (watched == m_tree->viewport() && event->type() == QEvent::Resize)
		fit_columns();
	if (watched == m_tree->viewport() && m_hold) {
		const QEvent::Type t = event->type();

		if (t == QEvent::MouseButtonPress) {
			const auto *press = static_cast<QMouseEvent *>(event);

			if (press->button() == Qt::LeftButton && m_tree->itemAt(press->pos())) {
				m_hold_at = press->pos();
				m_hold->start();
			}
		} else if (t == QEvent::MouseMove) {
			if ((static_cast<QMouseEvent *>(event)->pos() - m_hold_at).manhattanLength()
			    > QApplication::startDragDistance())
				m_hold->stop();
		} else if (t == QEvent::MouseButtonRelease || t == QEvent::Leave) {
			m_hold->stop();
		}
	}
	return QWidget::eventFilter(watched, event);
}

bool fzn_estate_tree::refresh()
{
	bool answered = false;
	/* A HOST THAT POLLS took the question asked and the answer given with the count it wrote
	 * (fuzzypickles, the day something goes wrong, sec 3): kept as other views keep theirs. */
	fzn_keep_answer answer(m_status);
	const QList<fzn_estate_row> rows = fzn_estate_rows(&m_rpc->c, &answered);
	if (!answered) {
		m_status->setText(QString::fromUtf8(fzn_gui_rpc_silent(m_rpc)));
		fzn_keep_answer::said(m_status);
		return false;
	}
	set_rows(rows);
	read_alone();
	answer.restore();
	return true;
}

/* A MACHINE BY ITS NAME: the name one of its peers gives, its key's start for none. */
QString fzn_estate_tree::machine_name(const QString &machine) const
{
	for (const fzn_estate_row &r : m_rows)
		if (machine_key(r) == machine && !r.name.isEmpty() && r.program.isEmpty())
			return r.name;
	for (const fzn_estate_row &r : m_rows)
		if (machine_key(r) == machine && !r.name.isEmpty())
			return r.name;
	return machine.left(8);
}

/* THE KEY A PEER IS IN CHARGE AS (sec 1949): its `host/acts-as`, its host key for one that does
 * not say. */
QString fzn_estate_tree::acts_as(const fzn_estate_row &r) const
{
	const QByteArray arg = QStringLiteral("setting host=%1 host/acts-as").arg(r.peer).toUtf8();
	const char *rest = nullptr;
	size_t rest_len = 0;

	if (fzn_rpc_node(&m_rpc->c, "get", arg.constData(), (size_t)arg.size(), &rest, &rest_len) == FZN_RPC_OK && rest) {
		const QString said = QString::fromUtf8(rest, (int)rest_len).trimmed().section(QLatin1Char(' '), 1);

		if (said.size() == 64)
			return said.toLower();
	}
	return r.peer.toLower();
}

/*
 * ONE MACHINE IN CHARGE, AND ANOTHER THERE that could be: lost, nobody could take it out for every
 * device or let a new one in, which is every pair joined by a code and left at that (fuzzypickles,
 * the day something goes wrong, item 4). Said while it can still be mended. Those in charge are
 * the estate's roots but a spare, which no device keeps and which only takes out (sec 1870), and
 * a machine's fallback key (sec 1939); each found by the key its peer acts as, and one that is no
 * peer listed here is not said of at all, as it cannot be named.
 */
void fzn_estate_tree::read_alone()
{
	QSet<QString> keys;
	bool acting = false, known = false;

	m_alone_peer.clear();
	m_alone->clear();
	keys = device_keys(&acting, &known);
	QSet<QString> machines;
	for (const fzn_estate_row &r : m_rows) {
		if (keys.isEmpty())
			break;
		if (r.lost || r.unlinked)
			continue;
		const QString as = keys.contains(r.peer.toLower()) ? r.peer.toLower() : acts_as(r);
		if (keys.remove(as))
			machines.insert(machine_key(r));
	}
	if (known && keys.isEmpty() && machines.size() == 1) {
		const QString machine = *machines.begin();

		/* WHOM TO PUT IN CHARGE: from here, a device of another machine, in hand -- a person's,
		 * which runs no program of its own -- the one chosen where it is one; from there, this
		 * one, where it is on another machine. */
		const fzn_estate_row *offer = nullptr;
		for (const fzn_estate_row &r : m_rows)
			if (acting ? !r.self && !r.lost && !r.unlinked && r.program.isEmpty() && machine_key(r) != machine
			                   && (!offer || r.peer == m_chosen_peer)
			           : r.self && machine_key(r) != machine)
				offer = &r;
		if (offer && acting) {
			m_alone_peer = offer->peer;
			m_alone->setText(tr("Only this device is in charge. Were it lost, no other could take it out or let a new one in. "
			                    "Put %1 in charge too, and either can.")
			                         .arg(machine_name(machine_key(*offer))));
			m_alone_put->setText(tr("Put %1 in charge").arg(machine_name(machine_key(*offer))));
		} else if (offer) {
			m_alone->setText(tr("Only %1 is in charge. Were it lost, no other device could take it out or let a new one in: "
			                    "put this device in charge too, there.")
			                         .arg(machine_name(machine)));
		}
	}
	m_alone->setVisible(!m_alone->text().isEmpty());
	m_alone_put->setVisible(!m_alone_peer.isEmpty());
}

/* THOSE IN CHARGE THAT ARE DEVICES, as the node lists them -- the lost ones not among them --
 * but a spare, which no device keeps and which only takes out (sec 1870), and a machine's
 * fallback key (sec 1939): their keys in lower case, `*known` clear where it would not say. */
QSet<QString> fzn_estate_tree::device_keys(bool *acting, bool *known) const
{
	QSet<QString> keys;
	auto *roots = new fzn_rpc_roots_t;
	fzn_rpc_spare_t spares[32];
	size_t n_spares = 0;

	*acting = *known = false;
	if (fzn_rpc_spare_list(&m_rpc->c, spares, sizeof spares / sizeof spares[0], &n_spares) != FZN_RPC_OK)
		n_spares = 0;
	if (fzn_rpc_roots(&m_rpc->c, roots) == FZN_RPC_OK && !roots->more) {
		*known = true;
		for (size_t i = 0; i < roots->count; i++) {
			bool spare = roots->root[i].fallback;

			for (size_t j = 0; j < n_spares && j < sizeof spares / sizeof spares[0]; j++)
				spare = spare || qstricmp(spares[j].key, roots->root[i].key) == 0;
			if (!spare)
				keys.insert(QString::fromLatin1(roots->root[i].key).toLower());
			*acting = *acting || roots->root[i].acting;
		}
	}
	delete roots;
	return keys;
}

QString fzn_estate_tree::alone_said() const { return m_alone->text(); }
QString fzn_estate_tree::alone_offered() const { return m_alone_peer; }

bool fzn_estate_tree::put_in_charge()
{
	const QString peer = m_alone_peer;

	if (peer.size() != 64)
		return false;
	const QByteArray key = peer.toLatin1();
	if (fzn_rpc_root_change(&m_rpc->c, 1, key.constData(), (size_t)key.size()) != FZN_RPC_OK) {
		m_status->setText(tr("Not put in charge: %1").arg(QString::fromUtf8(fzn_gui_rpc_silent(m_rpc))));
		return false;
	}
	QString name = peer.left(8);
	for (const fzn_estate_row &r : m_rows)
		if (r.peer == peer)
			name = machine_name(machine_key(r));
	refresh();
	m_status->setText(tr("%1 is in charge too, as soon as it hears of it: either of them can take the other out, or let a "
	                     "new device in.")
	                          .arg(name));
	return true;
}

void fzn_estate_tree::set_rows(const QList<fzn_estate_row> &rows)
{
	m_rows = rows;
	/* BY THE NAME IT HAD: marked lost, what it set after the line is undone here, its name among
	 * it, at the moment it must be told apart (fuzzypickles). The name last seen for it stands. */
	for (fzn_estate_row &r : m_rows) {
		if (!r.name.isEmpty())
			m_names.insert(r.peer, r.name);
		else if (r.lost)
			r.name = m_names.value(r.peer);
	}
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
	m_action_where.append(QString());
}

void fzn_estate_tree::add_action_where(const QString &program, const QString &text,
                                       std::function<void(const QString &, const QString &)> act)
{
	m_actions.append(qMakePair(text, std::move(act)));
	m_action_where.append(program);
}

/* WHETHER `program` RUNS ON THE MACHINE CHOSEN: one of its peers says so in host/program. */
bool fzn_estate_tree::runs_here(const QString &program) const
{
	if (program.isEmpty())
		return true;
	for (const fzn_estate_row &r : m_rows)
		if ((m_chosen_peer.isEmpty() ? (!m_chosen_machine.isEmpty() && machine_key(r) == m_chosen_machine)
		                             : r.peer == m_chosen_peer)
		    && r.program == program)
			return true;
	return false;
}

bool fzn_estate_tree::action_enabled(const QString &text) const
{
	for (int i = 0; i < m_actions.size(); i++)
		if (m_actions[i].first == text)
			return runs_here(m_action_where.value(i));
	return actions().contains(text);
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
		return QObject::tr("never answered");
	if (heard_s < 180)
		return QObject::tr("answering");
	return QObject::tr("no answer for %1").arg(fzn_span_words((uint32_t)qMin<qint64>(heard_s, 0xffffffff)));
}

QString fzn_estate_tree::machine_state(const QList<fzn_estate_row> &peers) const
{
	qint64 heard = -1, idle = 0, until = 0;
	int holds = 0;
	bool self = false, lost = false;
	for (const fzn_estate_row &r : peers) {
		lost = lost || r.lost;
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
	if (lost)
		said.prepend(tr("marked as lost"));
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

/* EACH COLUMN AS WIDE AS WHAT IT HOLDS, but the name's gives way first: at 300 px
 * it took its full width, and the state beside it read "this mach". Never under a
 * half where it wants that much, and cut short with the whole of it in the tip. */
void fzn_estate_tree::fit_columns()
{
	const int columns = m_tree->columnCount(), room = m_tree->viewport()->width();
	int others = 0;

	for (int c = 0; c < columns; c++)
		m_tree->resizeColumnToContents(c);
	for (int c = 1; c < columns; c++)
		others += m_tree->columnWidth(c);
	if (m_tree->columnWidth(0) + others > room)
		m_tree->setColumnWidth(0, qMax(qMin(room / 2, m_tree->columnWidth(0)), room - others));
}

void fzn_estate_tree::show_machines_only(bool only)
{
	m_only = only;
	m_machines->setVisible(!only);
	m_peers->setVisible(!only);
	if (only)
		m_peer_view = false;
	rebuild();
}

void fzn_estate_tree::rebuild()
{
	QStringList headers{ tr("Name"), tr("State"), tr("Alarms") };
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
	m_tree->setRootIsDecorated(!m_peer_view && !m_only);
	const QBrush grey(fzn_dim(palette()));
	auto own_cells = [&](QTreeWidgetItem *it, const QString &key) {
		const auto cells = m_cells.value(key.toLower());
		for (auto c = cells.constBegin(); c != cells.constEnd(); ++c)
			if (first_own + c.key() < headers.size())
				it->setText(first_own + c.key(), severity_word(c.value().second) + c.value().first);
	};
	auto peer_name = [](const fzn_estate_row &r) {
		QString n = r.name.isEmpty() ? QObject::tr("no name, key %1").arg(r.peer.left(8)) : r.name;
		if (!r.program.isEmpty())
			n += QStringLiteral(" (%1)").arg(r.program);
		if (r.self)
			n += QObject::tr(", this one");
		if (r.unlinked)
			n += QObject::tr(", unlinked");
		if (r.lost)
			n += QObject::tr(", marked as lost");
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
			auto *top = new QTreeWidgetItem(m_tree, QStringList{ name.isEmpty() ? tr("no name, %1").arg(m.left(8)) : name,
			                                                     machine_state(peers), alarms_words(alarms, worst) });
			top->setData(0, Qt::UserRole, m);
			top->setData(0, Qt::UserRole + 1, QString());
			top->setToolTip(0, top->text(0));
			own_cells(top, m);
			for (const fzn_estate_row &r : peers) {
				if (m_only)
					break;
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
	fit_columns();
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
		m_status->setText(m_only ? tr("%1.").arg(fzn_count_words(n_machines, "machine", "machines"))
		                         : tr("%1 with %2.").arg(fzn_count_words(n_machines, "machine", "machines"),
		                                        fzn_count_words(m_rows.size(), "peer", "peers")));
	}
	fzn_keep_answer::said(m_status); /* the view's own words, not an answer */
	if (!m_chosen_machine.isEmpty() || !m_chosen_peer.isEmpty())
		choose(m_chosen_peer.isEmpty() ? m_chosen_machine : m_chosen_peer);
}

void fzn_estate_tree::choose(const QString &machine_or_peer)
{
	const QString want = machine_or_peer.toLower();
	QTreeWidgetItemIterator it(m_tree);
	for (; *it; ++it) {
		const QString m = (*it)->data(0, Qt::UserRole).toString(), p = (*it)->data(0, Qt::UserRole + 1).toString();
		/* NOTHING NAMED IS "All machines" (sec 1820), its row empty in both
		 * roles; a peer naming no machine still has its own key in one. */
		if ((!p.isEmpty() && p == want) || (p.isEmpty() && m == want)) {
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

const fzn_estate_row *fzn_estate_tree::chosen_row() const
{
	const fzn_estate_row *first = nullptr;

	for (const fzn_estate_row &r : m_rows) {
		if (m_chosen_peer.isEmpty() ? machine_key(r) != m_chosen_machine : r.peer != m_chosen_peer)
			continue;
		/* A MACHINE IS THIS ONE where any peer of it is, and lost where one is. */
		if (r.self || r.lost)
			return &r;
		if (!first)
			first = &r;
	}
	return first;
}

/* WHAT IS STILL TO DO, said with what was done: the mark binds this device
 * alone, and a thief's removals from before the line are not undone by it. */
bool fzn_estate_tree::mark_lost(qint64 ago_s, bool keep_nothing)
{
	const fzn_estate_row *row = chosen_row();
	fzn_rpc_lost_told_t told;

	if (!row || row->self)
		return false;
	const QByteArray key = row->peer.toLatin1();
	const quint64 since = ago_s > 0 ? (quint64)(QDateTime::currentSecsSinceEpoch() - ago_s) : 0;
	/* IN CHARGE AS IT IS MARKED, for the lower k offered when it is taken out (lower_offered). */
	if (in_charge(row))
		m_in_charge_when_lost.insert(row->peer);
	else
		m_in_charge_when_lost.remove(row->peer);
	if (fzn_rpc_lost_mark(&m_rpc->c, key.constData(), since, keep_nothing ? 1 : 0, &told) != FZN_RPC_OK) {
		m_status->setText(tr("Not marked as lost: %1").arg(QString::fromUtf8(fzn_gui_rpc_silent(m_rpc))));
		return false;
	}
	refresh();
	/* WHAT IS LEFT TO DO, by who is in charge now: taking out for every device is one in
	 * charge's to do, and where none is left, nobody's but by the way back (fuzzypickles' walk
	 * of the day something goes wrong, item 4, which found the words naming what could not be). */
	QStringList said{ tr("Marked as lost on this device, which lets it in no more.") };
	if (!told.roots) {
		m_way_out.insert(QString::fromLatin1(key)); /* the row itself went with the refresh */
		said.append(no_one_left_words());
	} else if (told.acting)
		said.append(tr("If it will not turn up, take it out for all your devices: press it again. Until then, do the same "
		               "on each of your other devices."));
	else
		said.append(tr("If it will not turn up, take it out for all your devices on one of them that is in charge: this "
		               "one is not. Until then, do the same on each of your other devices."));
	if (told.removals)
		said.append(tr("It took the estate from %1 of yours before that time, which still counts: choose an earlier "
		               "time to undo it.")
		                    .arg(fzn_count_words((long long)told.removals, "device", "devices")));
	m_status->setText(said.join(QLatin1Char(' ')));
	return true;
}

/* NOBODY IN CHARGE LEFT, and the way that works, tried to its end (tool/live_alone.py). */
QString fzn_estate_tree::no_one_left_words() const
{
	return tr("It was the only device in charge, so no device left can take it out for all of them, or put another in "
	          "charge. With its backup there is a way: restore the backup on another device and put this device in charge "
	          "there; here, say it was found, as nothing a device marked lost does is heard. Once this one says it is in "
	          "charge, mark the lost one lost again choosing Lost just now, and take it out: an earlier time would also undo "
	          "its putting this device in charge, and you would be back where you started. Without a backup it stays out only where it is "
	          "marked lost: mark it so on each of your devices.");
}

unsigned fzn_estate_tree::lower_offered() const
{
	const fzn_estate_row *row = chosen_row();
	unsigned k = 0, offered = 0, fewer = 0;
	size_t members = 0;

	if (!row || row->self || fzn_rpc_trusted_k(&m_rpc->c, &k, &members, &offered, &fewer) != FZN_RPC_OK || !fewer || fewer >= k)
		return 0;
	/* MARKED LOST HERE, it is listed among the roots no more: as it was when marked. */
	return (row->lost && m_in_charge_when_lost.contains(row->peer)) || in_charge(row) ? fewer : 0;
}

bool fzn_estate_tree::in_charge(const fzn_estate_row *row) const
{
	bool in = false;

	/* AS THE KEY IT IS IN CHARGE AS (sec 1949): a device that joined acts as a root key of its
	 * own, which it says in `host/acts-as`; its host key, for one that does not say. */
	QString acts_as = row->peer;
	{
		const QByteArray arg = QStringLiteral("setting host=%1 host/acts-as").arg(row->peer).toUtf8();
		const char *rest = nullptr;
		size_t rest_len = 0;

		if (fzn_rpc_node(&m_rpc->c, "get", arg.constData(), (size_t)arg.size(), &rest, &rest_len) == FZN_RPC_OK && rest) {
			const QString said = QString::fromUtf8(rest, (int)rest_len).trimmed().section(QLatin1Char(' '), 1);

			if (said.size() == 64)
				acts_as = said;
		}
	}
	auto *roots = new fzn_rpc_roots_t;
	if (fzn_rpc_roots(&m_rpc->c, roots) == FZN_RPC_OK)
		for (size_t i = 0; i < roots->count && !in; i++)
			in = acts_as.compare(QString::fromLatin1(roots->root[i].key), Qt::CaseInsensitive) == 0;
	delete roots;
	return in;
}

bool fzn_estate_tree::take_out(unsigned lower_to)
{
	const fzn_estate_row *row = chosen_row();
	size_t voted = 0, refused = 0;
	unsigned now = 0;

	if (!row || row->self || !row->lost)
		return false;
	const QByteArray key = QByteArray::fromHex(row->peer.toLatin1());
	if (key.size() != 32
	    || fzn_rpc_machine_revoke(&m_rpc->c, reinterpret_cast<const uint8_t *>(key.constData()), &voted, &refused) != FZN_RPC_OK) {
		QString why = QString::fromUtf8(fzn_gui_rpc_silent(m_rpc)).trimmed();
		if (!why.isEmpty() && !why.endsWith(QLatin1Char('.')))
			why.append(QLatin1Char('.'));
		m_status->setText(tr("Not taken out: %1 It is refused on this device and no other.").arg(why));
		return false;
	}
	refresh();
	QStringList said{ refused ? tr("Taken out but for %n program(s) of it: try those again.", nullptr, (int)refused)
	                          : tr("Taken out: your other devices hear of it at once, or as each is next on.") };
	if (lower_to) {
		if (fzn_rpc_trusted_k_set(&m_rpc->c, lower_to, &now) != FZN_RPC_OK)
			said.append(tr("Fewer devices were not made enough: %1").arg(QString::fromUtf8(fzn_gui_rpc_silent(m_rpc))));
		else if (now == lower_to)
			said.append(tr("From now on %n of your devices in charge are enough to change who is.", nullptr, (int)lower_to));
		else
			said.append(tr("That %n device(s) be enough is asked: it holds once your other devices in charge ask it too.",
			               nullptr, (int)lower_to));
	}
	m_status->setText(said.join(QLatin1Char(' ')));
	return true;
}

bool fzn_estate_tree::mark_found()
{
	const fzn_estate_row *row = chosen_row();
	fzn_rpc_lost_told_t told;

	if (!row || row->self)
		return false;
	const QByteArray key = row->peer.toLatin1();
	if (fzn_rpc_lost_found(&m_rpc->c, key.constData(), &told) != FZN_RPC_OK) {
		m_status->setText(tr("Still marked as lost: %1").arg(QString::fromUtf8(fzn_gui_rpc_silent(m_rpc))));
		return false;
	}
	refresh();
	m_status->setText(tr("No longer marked as lost on this device. Do the same on each device you marked it on."));
	return true;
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

bool fzn_estate_tree::turn(bool on)
{
	const QByteArray target = chosen_target().toLatin1();
	if (target.isEmpty())
		return false;
	size_t held = 0;
	if (fzn_rpc_hostup_switch(&m_rpc->c, target.constData(), on ? 1 : 0, &held) != FZN_RPC_OK) {
		m_status->setText((on ? tr("Not turned on: %1") : tr("Not turned off: %1"))
		                          .arg(QString::fromUtf8(fzn_gui_rpc_silent(m_rpc))));
		return false;
	}
	refresh();
	m_status->setText(on ? tr("Turned on: woken if it is off, and kept up until turned off.")
	                  : held ? tr("Not switched off: %1 keep it up, and are followed.")
	                                   .arg(fzn_count_words((long long)held, "hold", "holds"))
	                         : tr("Turned off: it switches itself off now."));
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

QStringList fzn_estate_tree::actions() const
{
	QStringList words;

	if (m_can_ask)
		words << tr("Turn on") << tr("Turn off") << tr("Keep it up for an hour") << tr("Let it go");
	const fzn_estate_row *row = m_can_ask ? chosen_row() : nullptr;
	if (row && !row->self)
		words << (row->lost ? tr("It was found") : tr("Lost or stolen..."));
	if (row && row->lost)
		words << tr("It will not turn up...");
	for (const auto &a : m_actions)
		words << a.first;
	return words;
}

void fzn_estate_tree::add_setting(const fzn_estate_setting &setting) { m_settings.append(setting); }

QStringList fzn_estate_tree::settings() const
{
	QStringList out;

	for (const fzn_estate_setting &s : m_settings)
		out.append(s.label);
	return out;
}

/* THE CHOSEN MACHINE'S PEERS, or the one peer chosen. */
QStringList fzn_estate_tree::chosen_peers() const
{
	QStringList out;

	for (const fzn_estate_row &r : m_rows)
		if (m_chosen_peer.isEmpty() ? (!m_chosen_machine.isEmpty() && machine_key(r) == m_chosen_machine)
		                            : r.peer == m_chosen_peer)
			out.append(r.peer);
	return out;
}

QString fzn_estate_tree::setting(const QString &key) const
{
	for (const QString &peer : chosen_peers()) {
		const QByteArray arg = QStringLiteral("setting host=%1 %2").arg(peer, key).toUtf8();
		const char *rest = nullptr;
		size_t rest_len = 0;

		if (fzn_rpc_node(&m_rpc->c, "get", arg.constData(), (size_t)arg.size(), &rest, &rest_len) != FZN_RPC_OK || !rest)
			continue;
		const QString said = QString::fromUtf8(rest, (int)rest_len).trimmed();
		/* `host VALUE`, escaped as a line is; `absent` for none. */
		if (said.startsWith(QStringLiteral("absent")) || !said.contains(QLatin1Char(' ')))
			continue;
		return QUrl::fromPercentEncoding(said.section(QLatin1Char(' '), 1).toUtf8());
	}
	return QString();
}

bool fzn_estate_tree::set_setting(const QString &key, const QString &value)
{
	const QStringList peers = chosen_peers();
	int refused = 0;
	QString why;

	if (peers.isEmpty() || key.contains(QLatin1Char(' ')) || value.contains(QLatin1Char('\n')))
		return false;
	for (const QString &peer : peers) {
		const QByteArray arg = (value.isEmpty() ? QStringLiteral("setting host=%1 %2").arg(peer, key)
		                                        : QStringLiteral("setting host=%1 %2 %3").arg(peer, key, value))
		                               .toUtf8();
		const char *rest = nullptr;
		size_t rest_len = 0;

		if (fzn_rpc_node(&m_rpc->c, value.isEmpty() ? "remove" : "set", arg.constData(), (size_t)arg.size(), &rest, &rest_len)
		    != FZN_RPC_OK) {
			refused++;
			why = QString::fromUtf8(fzn_gui_rpc_silent(m_rpc));
		}
	}
	refresh();
	m_status->setText(refused ? tr("Not set on %n of its programs: %1", nullptr, refused).arg(why)
	                          : value.isEmpty() ? tr("Taken away on the machine.") : tr("Set on the machine."));
	return refused == 0;
}
