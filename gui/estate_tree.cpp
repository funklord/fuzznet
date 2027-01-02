/* The estate's machines and their peers: gui/estate_tree.h, sec 1820. */
#include "estate_tree.h"
#include "tab_as_read.h"
#include "type_here.h"
#include "keep_place.h"
#include <qtkit/qtkit_list.h>
#include <qtkit/qtkit_announce.h>
#include <qtkit/qtkit_flow_layout.h>
#include <qtkit/qtkit_refill.h>
#include "combo.h"
#include "contrast.h"
#include <qtkit/qtkit_finger.h>
#include <qtkit/qtkit_sheet.h>
#include "count_words.h"
#include "menu_exec.h"
#include "phone_layout.h"
#include "map_link.h"
#include "plain_label.h"
#include "ring_words.h"
#include "span_words.h"

#include "rpc_ask.h"

#include <QBrush>
#include <QUrl>
#include <QLineEdit>
#include <QMetaObject>
#include <QTimer>
#include <QMouseEvent>
#include <QApplication>
#include <QDateTime>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLocale>
#include <QMenu>
#include <QPointer>
#include <QPalette>
#include <QPushButton>
#include <QSignalBlocker>
#include <QTreeWidget>
#include <QVBoxLayout>

#include <QClipboard>
#include <QDesktopServices>
#include <QGuiApplication>
#include <QRegularExpression>

#include <stdlib.h>
#include <string.h>

#include <array>
#include <chrono>
#include <condition_variable>
#include <string>
#include <mutex>
#include <thread>
#include <vector>

/* ONE ASKING OFF THE WINDOW'S THREAD (sec 2030): what it was asked as, of which row, and whether
 * the person stopped waiting for it -- then nothing it found is shown. */
struct fzn_estate_tree::job {
	std::atomic<bool> stop{ false };
	QString key, text;
	bool answers = false; /* an action's, told to on_answered as it lands (sec 2057) */
};

/* THE TREE, AS A THREAD SEES IT: set to nothing under the lock as it goes, so that a thread
 * ending after it posts nothing to it. A call posted before is dropped with the tree's events. */
struct fzn_estate_tree::life {
	std::mutex lock;
	fzn_estate_tree *tree = nullptr;
};

/* A JOB'S CLIENT ON A PROGRAM'S ASK NOT SAID SAFE ON THREADS: each line handed to the window. */
struct fzn_estate_tree::hand {
	fzn_notebook_view_ask_t ask;
	void *ctx;
	std::shared_ptr<life> alive;
	std::shared_ptr<job> j;
};

/* THE KEYS A JOB OF NO ROW IS KEPT BY, beside the rows' keys of hex digits. */
#define FZN_ESTATE_JOB_JOIN QStringLiteral("\x01join")
#define FZN_ESTATE_JOB_SETTINGS QStringLiteral("\x01settings")
#define FZN_ESTATE_JOB_RELOAD QStringLiteral("\x01reload")
#define FZN_ESTATE_JOB_RINGS QStringLiteral("\x01rings")
#define FZN_ESTATE_JOB_MANY QStringLiteral("\x01many")
#define FZN_ESTATE_RINGS_MS 1500

/* WHAT A READ OF THE NODE FOUND (sec 2030), on whichever thread read it, touching no widget: the
 * rows, those in charge and the key each peer is in charge as (sec 1949), and how many a change
 * of who is takes. The window takes it whole. */
struct fzn_estate_facts {
	bool answered = false;
	QString silent;
	QList<fzn_estate_row> rows;
	bool roots_known = false, acting = false;
	QSet<QString> device_keys, roots; /* lower case */
	QHash<QString, QString> acts_as;  /* each peer's key, lower case, to the key it is in charge as */
	bool k_known = false;
	unsigned k = 0, fewer = 0;
};

/* A MACHINE BY ITS 16 HEX DIGITS: a peer naming none is a machine of its own. */
static QString fzn_estate_machine_of(const fzn_estate_row &r)
{
	return r.machine.isEmpty() ? r.peer.left(16) : r.machine;
}

/* A MACHINE BY ITS NAME among `rows`: the name one of its peers gives, its key's start for none. */
static QString fzn_estate_name_in(const QList<fzn_estate_row> &rows, const QString &machine)
{
	for (const fzn_estate_row &r : rows)
		if (fzn_estate_machine_of(r) == machine && !r.name.isEmpty() && r.program.isEmpty())
			return r.name;
	for (const fzn_estate_row &r : rows)
		if (fzn_estate_machine_of(r) == machine && !r.name.isEmpty())
			return r.name;
	return machine.left(8);
}

/* THE KEY A PEER IS IN CHARGE AS (sec 1949): its `host/acts-as`, its host key for one that does
 * not say; lower case. */
static QString fzn_estate_acts_as(fzn_gui_rpc *r, const QString &peer)
{
	const QByteArray arg = QStringLiteral("setting host=%1 host/acts-as").arg(peer).toUtf8();
	const char *rest = nullptr;
	size_t rest_len = 0;

	if (fzn_rpc_node(&r->c, "get", arg.constData(), (size_t)arg.size(), &rest, &rest_len) == FZN_RPC_OK && rest) {
		const QString said = QString::fromUtf8(rest, (int)rest_len).trimmed().section(QLatin1Char(' '), 1);

		if (said.size() == 64)
			return said.toLower();
	}
	return peer.toLower();
}

/* THOSE IN CHARGE: every root's key, and -- where the node listed them all -- those that are
 * devices, but a spare, which no device keeps and which only takes out (sec 1870), and a
 * machine's fallback key (sec 1939). */
static void fzn_estate_read_roots(fzn_gui_rpc *r, fzn_estate_facts *f)
{
	auto *roots = new fzn_rpc_roots_t;
	fzn_rpc_spare_t spares[32];
	size_t n_spares = 0;

	if (fzn_rpc_spare_list(&r->c, spares, sizeof spares / sizeof spares[0], &n_spares) != FZN_RPC_OK)
		n_spares = 0;
	if (fzn_rpc_roots(&r->c, roots) == FZN_RPC_OK) {
		for (size_t i = 0; i < roots->count; i++)
			f->roots.insert(QString::fromLatin1(roots->root[i].key).toLower());
		f->roots_known = !roots->more;
		for (size_t i = 0; f->roots_known && i < roots->count; i++) {
			bool spare = roots->root[i].fallback;

			for (size_t j = 0; j < n_spares && j < sizeof spares / sizeof spares[0]; j++)
				spare = spare || qstricmp(spares[j].key, roots->root[i].key) == 0;
			if (!spare)
				f->device_keys.insert(QString::fromLatin1(roots->root[i].key).toLower());
			f->acting = f->acting || roots->root[i].acting;
		}
	}
	delete roots;
}

/* WHERE EACH PEER WAS LAST, of the positions held here (sec 2190); a node that keeps none leaves
 * every row without. */
static void fzn_estate_read_places(fzn_gui_rpc *r, QList<fzn_estate_row> *rows)
{
	fzn_rpc_location_latest_t *people = nullptr;
	fzn_rpc_location_own_t *own = nullptr;
	size_t room = 0, n = 0, own_room = 0, n_own = 0;

	if (fzn_rpc_location_held(&r->c, &people, &room, &n, &own, &own_room, &n_own) == FZN_RPC_OK)
		for (fzn_estate_row &row : *rows)
			for (size_t i = 0; i < n_own; i++)
				if (row.peer.startsWith(QLatin1String(own[i].host), Qt::CaseInsensitive) && own[i].fix.utc_s > row.placed_s) {
					row.placed_s = own[i].fix.utc_s;
					row.lat_e7 = own[i].fix.lat_e7;
					row.lon_e7 = own[i].fix.lon_e7;
				}
	free(own);
	free(people);
}

/* THE ROWS AND WHO IS IN CHARGE, read through `r`: on a job's thread, or the window's for a
 * program that asks for it there (refresh). */
static void fzn_estate_fetch(fzn_gui_rpc *r, fzn_estate_facts *f)
{
	unsigned offered = 0;
	size_t members = 0;

	f->rows = fzn_estate_rows(&r->c, &f->answered);
	if (!f->answered) {
		f->silent = QString::fromUtf8(fzn_gui_rpc_silent(r));
		return;
	}
	fzn_estate_read_places(r, &f->rows);
	fzn_estate_read_roots(r, f);
	for (const fzn_estate_row &row : f->rows)
		f->acts_as.insert(row.peer.toLower(), row.acts_as.isEmpty() ? row.peer.toLower() : row.acts_as);
	f->k_known = fzn_rpc_trusted_k(&r->c, &f->k, &members, &offered, &f->fewer) == FZN_RPC_OK;
}

/* EACH SETTING `keys` NAMES ON EACH OF `peers`, read through `r`: by peer, then key; a key not
 * set left out, a peer that did not answer left out whole. */
static QHash<QString, QHash<QString, QString>> fzn_estate_read_settings(fzn_gui_rpc *r, const QStringList &peers,
                                                                       const QStringList &keys,
                                                                       const std::atomic<bool> &stop)
{
	QHash<QString, QHash<QString, QString>> out;

	for (const QString &peer : peers) {
		QHash<QString, QString> values;
		bool answered = true;

		for (const QString &key : keys) {
			const QByteArray arg = QStringLiteral("setting host=%1 %2").arg(peer, key).toUtf8();
			const char *rest = nullptr;
			size_t rest_len = 0;

			if (stop)
				return out;
			if (fzn_rpc_node(&r->c, "get", arg.constData(), (size_t)arg.size(), &rest, &rest_len) != FZN_RPC_OK || !rest) {
				answered = false;
				continue;
			}
			const QString said = QString::fromUtf8(rest, (int)rest_len).trimmed();
			/* `host VALUE`, escaped as a line is; `absent` for none. */
			if (said.startsWith(QStringLiteral("absent")) || !said.contains(QLatin1Char(' ')))
				continue;
			values.insert(key, QUrl::fromPercentEncoding(said.section(QLatin1Char(' '), 1).toUtf8()));
		}
		if (answered)
			out.insert(peer, values);
	}
	return out;
}

/* A WAIT ON A JOB'S THREAD that ends early when the person stops waiting: whether it was not. */
static bool fzn_estate_wait(int ms, const std::atomic<bool> &stop)
{
	for (int waited = 0; waited < ms && !stop; waited += 20)
		std::this_thread::sleep_for(std::chrono::milliseconds(20));
	return !stop;
}

/* ---- the rows, through the node ----------------------------------------- */

/* THE C ROWS (local/estate.h), as many as the node names, as the tree's. */
QList<fzn_estate_row> fzn_estate_rows(fzn_rpc_t *c, bool *answered)
{
	QList<fzn_estate_row> rows;
	std::vector<fzn_rpc_estate_row_t> got; /* none first, which asks how many */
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
	r.out = g.out != 0;
	r.keeps_place = g.keeps_place;
	r.beside = g.beside != 0;
	r.ring_refused = g.ring_refused;
	r.groups = QString::fromLatin1(g.groups).split(QLatin1Char(' '), Qt::SkipEmptyParts);
	r.version = QString::fromLatin1(g.version);
	r.acts_as = QString::fromLatin1(g.acts_as).toLower();
	return r;
}

/* ---- the widget -------------------------------------------------------- */

fzn_estate_tree::fzn_estate_tree(fzn_notebook_view_ask_t ask, void *ask_ctx, QWidget *parent)
    : QWidget(parent), m_rpc(new fzn_gui_rpc), m_can_ask(ask != nullptr), m_ask(ask), m_ask_ctx(ask_ctx),
      m_life(std::make_shared<life>())
{
	m_life->tree = this;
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
	wake.label = tr("Is switched on from afar by");
	wake.hint = tr("the address of its network card, as 52:54:00:12:34:56, or object and the name of a smart plug");
	/* AN ADDRESS ALONE is what a card's label and a router's list give. */
	wake.sent = [](const QString &typed) {
		static const QRegularExpression mac(QStringLiteral("^[0-9A-Fa-f]{2}([:-][0-9A-Fa-f]{2}){5}( .*)?$"));

		return mac.match(typed).hasMatch() ? QStringLiteral("lan ") + typed : typed;
	};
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
	qtkit_announce_changes(m_status);
	m_status->setWordWrap(true);
	/* ONE AMONG HUNDREDS, AND MANY AT ONCE, sec 2355: after the two where there is room, and on
	 * lines of their own under them where there is not. */
	auto *way = new qtkit_flow_layout(nullptr, -1, -1, -1);
	m_find = new QLineEdit(this);
	m_find->setObjectName(QStringLiteral("estate_find"));
	m_find->setPlaceholderText(tr("Find a machine"));
	m_find->setAccessibleName(tr("Find a machine by its name, address, program or group"));
	m_find->setClearButtonEnabled(true);
	qtkit_name_clear_button(m_find);
	m_sort = new fzn_combo_box(this);
	m_sort->setAccessibleName(tr("Which machines are shown"));
	m_choose_several = new QPushButton(tr("Several"), this);
	m_choose_several->setCheckable(true);
	m_choose_several->setToolTip(tr("Tick machines, and do one thing to all of them"));
	way->addWidget(m_machines);
	way->addWidget(m_peers);
	way->addWidget(m_find);
	way->addWidget(m_sort);
	way->addWidget(m_choose_several);
	connect(m_find, &QLineEdit::textChanged, [this]() { rebuild(); });
	connect(m_sort, &QComboBox::currentIndexChanged, [this](int) {
		const QString sort = m_sort->currentData().toString();

		if (sort != m_sorted_out) {
			m_sorted_out = sort;
			rebuild();
		}
	});
	connect(m_choose_several, &QPushButton::clicked, [this](bool on) { choose_several(on); });
	m_many = new QWidget(this);
	{
		auto *f = new qtkit_flow_layout(m_many, 0, -1, -1);

		m_many_all = new QPushButton(tr("All shown"), m_many);
		m_many_all->setAccessibleName(tr("Tick every machine shown"));
		m_many_none = new QPushButton(tr("None"), m_many);
		m_many_none->setAccessibleName(tr("Take every tick away"));
		m_many_do = new QPushButton(tr("With the %1 ticked...").arg(0), m_many);
		m_many_stop = new QPushButton(tr("Stop"), m_many);
		m_many_stop->setAccessibleName(tr("Stop asking the machines that are left"));
		f->addWidget(m_many_all);
		f->addWidget(m_many_none);
		f->addWidget(m_many_do);
		f->addWidget(m_many_stop);
		connect(m_many_all, &QPushButton::clicked, [this]() { tick_shown(true); });
		connect(m_many_none, &QPushButton::clicked, [this]() { tick_shown(false); });
		connect(m_many_do, &QPushButton::clicked,
		        [this]() { open_many(m_many_do->mapToGlobal(QPoint(0, m_many_do->height()))); });
		connect(m_many_stop, &QPushButton::clicked, [this]() { stop_many(); });
	}
	m_many->hide();
	m_alone = fzn_plain_label(this);
	m_alone->setWordWrap(true);
	m_alone->hide();
	m_alone_put = new QPushButton(this);
	m_alone_put->hide();
	connect(m_alone_put, &QPushButton::clicked, [this]() { (void)put_in_charge(); });
	/* SORTED BY A COLUMN'S TITLE PRESSED, sec 1992: a state worst first, words in order; again
	 * the other way. */
	m_tree->header()->setSectionsClickable(true);
	connect(m_tree->header(), &QHeaderView::sectionClicked, [this](int section) {
		const int first_own = m_peer_view ? 6 : 3;
		const bool own = section >= first_own;
		const bool alarms = !own && section == 2; /* the worst first, as a state (sec 2355) */
		const int index = own ? section - first_own : section;
		bool states = false;

		for (const auto &cells : m_states)
			states = states || (own && cells.contains(index));
		if (m_sort_column == index && m_sort_own == own)
			m_sort_order = m_sort_order == Qt::AscendingOrder ? Qt::DescendingOrder : Qt::AscendingOrder;
		else
			m_sort_order = states || alarms ? Qt::DescendingOrder : Qt::AscendingOrder;
		m_sort_column = index;
		m_sort_own = own;
		rebuild();
	});
	/* JOINING, sec 1992: in the list and not a dialog, which aborts an Android app under
	 * TalkBack, as the setting's words are typed here too. */
	m_add_machine = new QPushButton(tr("Add a machine..."), this);
	m_add_machine->setVisible(m_can_ask);
	connect(m_add_machine, &QPushButton::clicked, [this]() { show_join(m_join->isHidden()); });
	m_join = new QWidget(this);
	{
		auto *j = new QVBoxLayout(m_join);
		auto *key_row = new QHBoxLayout, *paste_row = new QHBoxLayout, *answer_row = new QHBoxLayout;
		auto *copy_key = new QPushButton(tr("Copy"), m_join), *copy_answer = new QPushButton(tr("Copy"), m_join);
		auto *close = new QPushButton(tr("Close"), m_join);
		/* TWO COPIES, SAID APART, sec 2120: both "Copy" to a screen reader
		 * once the line is shown beside the key, and nothing said which. */
		copy_key->setAccessibleName(tr("Copy this machine's key"));
		copy_answer->setAccessibleName(tr("Copy the line for the new machine"));

		m_join_said = fzn_plain_label(m_join);
		m_join_said->setWordWrap(true);
		m_join_said->setText(tr("A new machine joins by three steps. On it, its key below is given on a machine the "
		                        "others know, here in its list: paste it there and let it in. That one gives a line "
		                        "back: paste it here on the new machine, and join."));
		m_join_key = new QLineEdit(m_join);
		m_join_key->setReadOnly(true);
		m_join_key->setObjectName(QStringLiteral("estate_join_key"));
		m_join_key->setAccessibleName(tr("This machine's key, to give on a machine the others know"));
		m_join_paste = new QLineEdit(m_join);
		m_join_paste->setObjectName(QStringLiteral("estate_join_paste"));
		m_join_paste->setAccessibleName(tr("What the other machine gave"));
		m_join_paste->setPlaceholderText(tr("Paste what the other machine gave"));
		m_join_go = new QPushButton(tr("Let it in"), m_join);
		m_join_go->setEnabled(false);
		m_join_answer = new QLineEdit(m_join);
		m_join_answer->setReadOnly(true);
		m_join_answer->setObjectName(QStringLiteral("estate_join_answer"));
		m_join_answer->setAccessibleName(tr("The line to give on the new machine"));
		key_row->addWidget(m_join_key, 1);
		key_row->addWidget(copy_key);
		paste_row->addWidget(m_join_paste, 1);
		paste_row->addWidget(m_join_go);
		answer_row->addWidget(m_join_answer, 1);
		answer_row->addWidget(copy_answer);
		j->addWidget(m_join_said);
		j->addLayout(key_row);
		j->addLayout(paste_row);
		j->addLayout(answer_row);
		j->addWidget(close, 0, Qt::AlignLeft);
		m_join_answer->hide();
		copy_answer->setVisible(false);
		connect(copy_key, &QPushButton::clicked, [this]() {
			QGuiApplication::clipboard()->setText(m_join_key->text());
			m_status->setText(tr("This machine's key is copied: give it on a machine the others know."));
		});
		connect(copy_answer, &QPushButton::clicked, [this]() {
			QGuiApplication::clipboard()->setText(m_join_answer->text());
			m_status->setText(tr("The line is copied: give it on the new machine within a day."));
		});
		/* THE COPY BESIDE THE LINE shown with it, and only then (admit). */
		copy_answer->setObjectName(QStringLiteral("estate_join_copy_answer"));
		connect(close, &QPushButton::clicked, [this]() { show_join(false); });
		connect(m_join_paste, &QLineEdit::textChanged, [this]() {
			if (!joining())
				offer_join();
		});
		connect(m_join_paste, &QLineEdit::returnPressed, [this]() {
			if (m_join_go->isEnabled())
				join_pasted();
		});
		connect(m_join_go, &QPushButton::clicked, [this]() { join_pasted(); });
	}
	m_join->hide();
	auto *col = new QVBoxLayout(this);
	col->addLayout(way);
	col->addWidget(m_tree, 1);
	col->addWidget(m_many);
	col->addWidget(m_alone);
	col->addWidget(m_alone_put, 0, Qt::AlignLeft);
	col->addWidget(m_add_machine, 0, Qt::AlignLeft);
	col->addWidget(m_join);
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
		/* FOR THOSE TICKED, sec 2355, whichever row is the current one. */
		if (m_typed) {
			const auto with = std::move(m_typed);

			m_typed = nullptr;
			with(m_edit->text().trimmed());
			return;
		}
		/* THE MACHINE IT WAS OPENED FOR, sec 2025: opened for A, it followed
		 * the choice to B and set B. Another chosen, or A gone, nothing is
		 * set, said. */
		if (m_chosen_machine != m_edit_machine || m_chosen_peer != m_edit_peer) {
			edit_moved();
			return;
		}
		if (chosen_peers().isEmpty()) {
			m_status->setText(tr("%1 is no longer listed; %2 was not set.").arg(m_edit_said, m_edit->accessibleName()));
			return;
		}
		QString value = m_edit->text().trimmed();
		for (const fzn_estate_setting &s : m_settings)
			if (s.key == m_edit_key && s.sent && !value.isEmpty())
				value = s.sent(value);
		(void)set_setting(m_edit_key, value);
	});
	connect(m_machines, &QPushButton::clicked, [this]() { show_peers(false); });
	connect(m_peers, &QPushButton::clicked, [this]() { show_peers(true); });
	connect(m_tree, &QTreeWidget::currentItemChanged, [this](QTreeWidgetItem *now, QTreeWidgetItem *) {
		m_chosen_machine = now ? now->data(0, Qt::UserRole).toString() : QString();
		m_chosen_peer = now ? now->data(0, Qt::UserRole + 1).toString() : QString();
		if (!m_edit->isHidden() && !m_typed && (m_chosen_machine != m_edit_machine || m_chosen_peer != m_edit_peer))
			edit_moved();
		read_settings_later();
		read_alone(); /* another machine chosen is the one offered to be put in charge */
		if (m_on_chosen)
			m_on_chosen(m_chosen_machine, m_chosen_peer);
	});
	qtkit_choose_by_screen_reader(m_tree, nullptr);
	/* A FINGER HAS THE ROW, not the arrow of 20 pixels alone. */
	qtkit_open_by_tap(m_tree);
	connect(m_tree, &QTreeWidget::customContextMenuRequested, [this](const QPoint &at) { open_menu(at); });
	/* A MACHINE TICKED by its box, or by a press anywhere on its row (sec 2355): a box alone is
	 * a small thing for a finger. */
	connect(m_tree, &QTreeWidget::itemPressed, [this](QTreeWidgetItem *it, int) { m_pressed_state = (int)it->checkState(0); });
	connect(m_tree, &QTreeWidget::itemClicked, [this](QTreeWidgetItem *it, int) {
		if (m_several && (it->flags() & Qt::ItemIsUserCheckable) && (int)it->checkState(0) == m_pressed_state)
			it->setCheckState(0, it->checkState(0) == Qt::Checked ? Qt::Unchecked : Qt::Checked);
		m_pressed_state = -1;
	});
	connect(m_tree, &QTreeWidget::itemChanged, [this](QTreeWidgetItem *it, int column) {
		if (m_several && column == 0 && (it->flags() & Qt::ItemIsUserCheckable))
			tick(it->data(0, Qt::UserRole).toString(), it->checkState(0) == Qt::Checked);
	});
	/* A PRESS HELD (sec 1541): a phone's long press sends no context-menu
	 * request (fuzzypickles, inbox 20261214T0125Z: on a phone none of the
	 * four acts could be reached), so a press held FZN_ESTATE_HOLD_MS without
	 * moving opens the same menu where it began. Counted from when the
	 * press was made, not when the tree heard it (sec 2079): a finger's
	 * comes half a second late from qtkit 52cc439 on. */
	m_hold = new QTimer(this);
	m_hold->setSingleShot(true);
	m_hold->setInterval(FZN_ESTATE_HOLD_MS);
	connect(m_hold, &QTimer::timeout, [this]() { open_menu(m_hold_at); });
	m_ring_tick = new QTimer(this);
	m_ring_tick->setInterval(FZN_ESTATE_RINGS_MS);
	connect(m_ring_tick, &QTimer::timeout, [this]() { (void)read_rings(); });
	m_tree->viewport()->installEventFilter(this);
	/* THE LINE STAYS UNDER THE LIST, where other views move theirs to the button
	 * pressed (answer_near.h): moved above it, every row was one lower and the next
	 * click hit another machine (diskcfgd, inbox 20261215T1600Z). Nothing here is
	 * answered but by the menu, which is in the list. */
	rebuild();
	fzn_tab_as_read(this);
}

fzn_estate_tree::~fzn_estate_tree()
{
	/* A THREAD STILL ASKING keeps its job alive and answers nobody. */
	{
		std::lock_guard<std::mutex> hold(m_life->lock);
		m_life->tree = nullptr;
	}
	for (const auto &j : m_jobs)
		j->stop = true;
	delete m_rpc;
}

void fzn_estate_tree::open_menu(const QPoint &at)
{
	if (!m_tree->itemAt(at))
		return;
	/* THE ROW PRESSED is the one acted on. */
	m_tree->setCurrentItem(m_tree->itemAt(at));
	/* WHILE SEVERAL ARE CHOSEN the menu is theirs, sec 2355, and not the row's. */
	if (m_several) {
		open_many(m_tree->viewport()->mapToGlobal(at));
		return;
	}
	QMenu menu;
	/* BUILT IN: the two a person needs of any machine (sec 1815) -- where
	 * the tree can ask a node; one fed rows with no ask could only fail
	 * them (raidcfgd, inbox 20261213T1800Z), and its program adds its own. */
	/* THE PLAIN SWITCH first (sec 1827): on until turned off; off once
	 * nothing else holds it. */
	QAction *on = m_can_ask ? menu.addAction(tr("Turn on")) : nullptr;
	QAction *off = m_can_ask ? menu.addAction(tr("Turn off")) : nullptr;
	/* GREYED WITH WHY for a person who may not (sec 1992): there, where it is looked for. */
	menu.setToolTipsVisible(true);
	connect(&menu, &QMenu::hovered, [this](QAction *a) {
		if (!a->isEnabled() && !a->statusTip().isEmpty())
			m_status->setText(a->statusTip());
	});
	if (off && !why_not(off->text()).isEmpty())
		grey(&menu, off, why_not(off->text()));
	QAction *up = m_can_ask ? menu.addAction(tr("Keep it up for an hour")) : nullptr;
	QAction *go = m_can_ask ? menu.addAction(tr("Let it go")) : nullptr;
	/* GONE, OR BACK (sec 1831): never this machine, which is in hand. */
	const fzn_estate_row *row = m_can_ask ? chosen_row() : nullptr;
	/* MISLAID, before it is lost (sec 2183): first of the two, and there for a lost one too. */
	const bool rang = rings(), was_lost = row && row->lost;
	const QString machine_of = m_chosen_machine, peer_of = m_chosen_peer;
	QAction *sound = row && !row->self ? menu.addAction(rang ? tr("Stop it ringing") : tr("Make it ring")) : nullptr;
	QAction *insist = row && ring_refused_there() && !rang ? menu.addAction(tr("Make it ring all the same")) : nullptr;
	/* WHAT WAS REFUSED AT THIS DEVICE'S OWN RINGING, undone here as it said (sec 2194). */
	QAction *again = refuses_ring() ? menu.addAction(tr("Let it make this device ring again")) : nullptr;
	/* WHERE IT IS, first of what finds it, where that is known (sec 2190): asked of nobody. */
	QAction *where = placed_row() ? menu.addAction(tr("Show on a map")) : nullptr;
	QAction *lost = row && !row->self ? menu.addAction(row->lost ? tr("It was found") : tr("Lost or stolen..."))
	                                  : nullptr;
	/* AND AN OLD ONE, sec 2198: to be rid of a router replaced, it had to be called lost. */
	QAction *out = row && !row->self ? menu.addAction(row->lost ? tr("It will not turn up...") : tr("I no longer use it...")) : nullptr;
	/* ONE ASKING AT A TIME OF A ROW (sec 2030): the built-ins greyed while it waits, with why. */
	const QList<QAction *> built_in{ on, off, up, go, sound, insist, again, lost, out };
	for (QAction *a : built_in)
		if (a && asking())
			grey(&menu, a, why_not(a->text()));
	/* SETTINGS, sec 1946: each with its values, the one standing ticked, or words to type. */
	QList<QPair<QAction *, QPair<int, QString>>> set_to, choose_to;
	const bool choices = !m_choices.isEmpty() && !chosen_machine().isEmpty();
	if ((m_can_ask && !m_settings.isEmpty()) || choices) {
		QMenu *settings = menu.addMenu(tr("Settings"));

		/* READ OFF THE WINDOW'S THREAD as the machine is chosen (sec 2030): until then none is
		 * ticked, and that is said. */
		if (m_can_ask && !m_settings.isEmpty() && !settings_read())
			settings->addAction(tr("Reading its settings..."))->setEnabled(false);
		for (int i = 0; m_can_ask && i < m_settings.size(); i++) {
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
		/* A PROGRAM'S CHOICES, sec 1992: the three ways, the one standing ticked. */
		for (int i = 0; choices && i < m_choices.size(); i++) {
			const QString now = choice(m_choices[i].key);
			const QStringList words = choice_words(m_choices[i].key);
			const QStringList values{ QString(), QStringLiteral("yes"), QStringLiteral("no") };
			QMenu *one = settings->addMenu(m_choices[i].label);

			for (int v = 0; v < values.size(); v++) {
				QAction *a = one->addAction(words.value(v));

				a->setCheckable(true);
				a->setChecked(now == values[v]);
				choose_to.append({ a, { i, values[v] } });
			}
		}
	}
	QList<QAction *> theirs;
	if (m_can_ask && !m_actions.isEmpty())
		menu.addSeparator();
	for (int i = 0; i < m_actions.size(); i++) {
		QAction *a = menu.addAction(m_actions[i].first);

		/* GREYED WHERE ITS PROGRAM DOES NOT RUN, said in its words to a reader. */
		if (!runs_here(m_action_where.value(i)))
			grey(&menu, a, tr("%1 does not run on this machine").arg(m_action_where.value(i)));
		theirs.append(a);
	}
	/* ASKED OFF THE WINDOW'S THREAD (sec 1992), and stopped waiting for. */
	QList<QAction *> asked_by;
	if (!m_asked_actions.isEmpty() && m_actions.isEmpty() && m_can_ask)
		menu.addSeparator();
	for (const asked_action &one : m_asked_actions) {
		QAction *a = menu.addAction(one.text);
		const QString why = why_not(one.text);

		if (!why.isEmpty())
			grey(&menu, a, why);
		asked_by.append(a);
	}
	QAction *stop = asking() ? menu.addAction(tr("Stop waiting for its answer")) : nullptr;
	QPointer<fzn_estate_tree> here(this);
	QAction *picked = fzn_menu_exec(&menu, m_tree, m_tree->viewport()->mapToGlobal(at));
	if (!here || !picked)
		return;
	/* ANOTHER CHOSEN while it stood, by the program or a refill: what was pressed was meant for
	 * the one the menu was opened on. */
	if (m_chosen_machine != machine_of || m_chosen_peer != peer_of) {
		m_status->setText(tr("Nothing was done: another was chosen while the menu was open."));
		return;
	}
	for (const auto &t : choose_to)
		if (picked && picked == t.first) {
			(void)set_choice(m_choices[t.second.first].key, t.second.second);
			return;
		}
	for (int i = 0; i < asked_by.size(); i++)
		if (picked && picked == asked_by[i]) {
			(void)ask_action(m_asked_actions[i].text);
			return;
		}
	if (picked && picked == stop) {
		stop_asking();
		return;
	}
	for (const auto &t : set_to)
		if (picked && picked == t.first) {
			const fzn_estate_setting &s = m_settings[t.second.first];

			if (t.second.second == QStringLiteral("\x01")) {
				(void)set_setting(s.key, QString());
			} else if (s.values.isEmpty()) {
				m_edit_key = s.key;
				m_edit_machine = m_chosen_machine;
				m_edit_peer = m_chosen_peer;
				m_edit_said = machine_name(chosen_machine());
				m_edit->setAccessibleName(s.label);
				m_edit->setPlaceholderText(s.hint.isEmpty() ? s.label : s.hint);
				m_edit->setText(setting(s.key));
				m_edit->show();
				fzn_type_here(m_edit);
				m_status->setText(s.hint.isEmpty() ? tr("%1: type it, and press Enter.").arg(s.label)
				                                   : tr("%1: type %2, and press Enter.").arg(s.label, s.hint));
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
	else if (picked && picked == sound)
		/* WHAT ITS WORDS SAID, though the ring ended meanwhile: "Stop it ringing" started one. */
		(void)ring(!rang);
	else if (picked && picked == insist)
		(void)ring_all_the_same();
	else if (picked && picked == again)
		(void)let_ring();
	else if (picked && picked == where)
		(void)show_on_map();
	else if (picked && picked == lost) {
		/* READ AGAIN: the menu ran the event loop, and a refresh in it
		 * made the rows anew. */
		row = chosen_row();
		if (row && was_lost && row->lost)
			mark_found();
		else if (row && !was_lost)
			ask_lost_at(m_tree, m_tree->viewport()->mapToGlobal(at));
	} else if (picked && picked == out) {
		ask_out(at);
	}
	for (int i = 0; i < theirs.size(); i++)
		if (picked == theirs[i])
			m_actions[i].second(m_chosen_machine, m_chosen_peer);
}

/* THE SETTING TYPED FOR ANOTHER MACHINE THAN THE ONE CHOSEN NOW, sec 2025:
 * put away, and said, rather than set on the one chosen since. */
void fzn_estate_tree::edit_moved()
{
	m_edit->hide();
	m_status->setText(tr("%1 was not set on %2: another was chosen. Open it again from the machine's menu.")
	                          .arg(m_edit->accessibleName(), m_edit_said));
}

/* WHEN IT WAS LAST IN HAND, as a second menu: the answer is the line between
 * what its owner did and what may be a thief's, and picking one is the going
 * ahead -- nothing is marked by the first press. A menu, so a phone's host
 * shows it as it shows every other (menu_exec.h). */
void fzn_estate_tree::ask_lost_at(QWidget *over, const QPoint &at)
{
	const fzn_estate_row *row = chosen_row();

	if (!row || row->self || row->lost)
		return;
	QMenu menu;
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

	m_status->setText(m_way_out.contains(row->peer)
	                          ? tr("Since when was it out of your hands? Choose Lost just now: it put this device in charge "
	                               "after it was lost, and an earlier time would undo that too.")
	                          : tr("Since when was it out of your hands? What it did since then is undone on this device."));
	for (const auto &c : choices)
		offered.append(menu.addAction(c.words));
	if (m_on_shown)
		m_on_shown();
	QPointer<fzn_estate_tree> here(this);
	const QString machine_of = m_chosen_machine, peer_of = m_chosen_peer;
	QAction *picked = fzn_menu_exec(&menu, over, at);
	if (!here)
		return;
	/* SINCE WHEN was asked of one device: never answered for another chosen meanwhile. */
	row = chosen_row();
	if (!row || m_chosen_machine != machine_of || m_chosen_peer != peer_of) {
		m_status->setText(tr("Not marked: it is not the one chosen any more."));
		return;
	}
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
	QMenu menu;
	const fzn_estate_row *row = chosen_row();

	if (!row || row->self)
		return;
	const bool lost = row->lost;
	/* NOT ASKED WHERE IT COULD ONLY BE REFUSED: said instead where it can be done, or how. */
	bool acting = false, known = false;
	const QSet<QString> in_charge = device_keys(&acting, &known);
	if (known && !acting) {
		m_status->setText(in_charge.isEmpty() ? no_one_left_words()
		                  : !lost ? tr("This device is not in charge: take it out for all your devices on one that is.")
		                          : tr("This device is not in charge: take it out for all your devices on one that "
		                                      "is. Until then it is refused on this device and no other."));
		return;
	}

	m_status->setText(lost ? tr("Take it out for all your devices? None of them lets it in again, and what it did since it was lost "
	                            "is undone on each. If it turns up after all, it joins as a new device.")
	                       : tr("Take %1 out for all your devices? None of them lets it in again; what it did stays. Used again, it "
	                            "joins as a new device. What only it holds, copy off it first.")
	                                 .arg(machine_name(chosen_machine())));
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
	QPointer<fzn_estate_tree> here(this);
	const QString machine_of = m_chosen_machine, peer_of = m_chosen_peer;
	QAction *picked = fzn_menu_exec(&menu, m_tree, m_tree->viewport()->mapToGlobal(at));
	if (!here)
		return;
	if (m_chosen_machine != machine_of || m_chosen_peer != peer_of) {
		m_status->setText(tr("Nothing was done: another was chosen while the menu was open."));
		return;
	}
	if (picked && picked == yes)
		(void)take_out(0, !lost);
	else if (picked && picked == and_lower)
		(void)take_out(lower, !lost);
	else
		m_status->setText(lost ? tr("Not taken out: it is refused on this device and no other.") : tr("Not taken out: nothing changed."));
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
				m_hold->start(qMax(0, FZN_ESTATE_HOLD_MS - qtkit_finger_down_for()));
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
	fzn_estate_facts f;
	/* A HOST THAT POLLS took the question asked and the answer given with the count it wrote
	 * (fuzzypickles, the day something goes wrong, sec 3): kept as other views keep theirs. */
	fzn_keep_answer answer(m_status);
	fzn_estate_fetch(m_rpc, &f);
	if (!f.answered) {
		m_status->setText(f.silent);
		fzn_keep_answer::said(m_status);
		return false;
	}
	take(f);
	answer.restore();
	return true;
}

/* READ AGAIN OFF THE WINDOW'S THREAD (sec 2030): one read at a time, the rows taken as it ends. */
bool fzn_estate_tree::reload()
{
	if (!m_can_ask)
		return false;
	if (m_jobs.contains(FZN_ESTATE_JOB_RELOAD))
		return true;
	fzn_estate_tree *self = this; /* touched only by what lands, on the window's thread */
	return run(FZN_ESTATE_JOB_RELOAD, tr("Reading the list"),
	           [self](fzn_gui_rpc *r, const std::atomic<bool> &) -> std::function<void()> {
		           auto f = std::make_shared<fzn_estate_facts>();

		           fzn_estate_fetch(r, f.get());
		           return [self, f]() {
			           fzn_keep_answer answer(self->m_status);

			           if (!f->answered) {
				           self->m_status->setText(f->silent);
				           fzn_keep_answer::said(self->m_status);
				           return;
			           }
			           self->take(*f);
			           answer.restore();
		           };
	           });
}

/* WHAT A READ FOUND, taken by the window: the rows shown, and who is in charge kept to say. */
void fzn_estate_tree::take(const fzn_estate_facts &f)
{
	m_roots_known = f.roots_known;
	m_acting = f.acting;
	m_device_keys = f.device_keys;
	m_roots = f.roots;
	m_acts_as = f.acts_as;
	m_k_known = f.k_known;
	m_k = f.k;
	m_fewer = f.fewer;
	set_rows(f.rows);
	read_alone();
}

QString fzn_estate_tree::machine_name(const QString &machine) const { return fzn_estate_name_in(m_rows, machine); }

/*
 * ONE MACHINE IN CHARGE, AND ANOTHER THERE that could be: lost, nobody could take it out for every
 * device or let a new one in, which is every pair joined by a code and left at that (fuzzypickles,
 * the day something goes wrong, item 4). Said while it can still be mended. Those in charge are
 * the estate's roots but a spare, which no device keeps and which only takes out (sec 1870), and
 * a machine's fallback key (sec 1939); each found by the key its peer acts as, and one that is no
 * peer listed here is not said of at all, as it cannot be named. From what the last read found.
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
		QSet<QString> could;
		for (const fzn_estate_row &r : m_rows) {
			const bool chosen = m_chosen_peer.isEmpty() ? machine_key(r) == m_chosen_machine : r.peer == m_chosen_peer;

			if (!(acting ? !r.self && !r.lost && !r.unlinked && r.program.isEmpty() && machine_key(r) != machine
			             : r.self && machine_key(r) != machine))
				continue;
			could.insert(machine_key(r));
			if (!offer || chosen)
				offer = &r;
		}
		if (offer && acting) {
			m_alone_peer = offer->peer;
			m_alone->setText(tr("Only this device is in charge. Were it lost, no other could take it out or let a new one in. "
			                    "Put %1 in charge too, and either can.")
			                         .arg(machine_name(machine_key(*offer))));
			/* AND THAT THE CHOICE IS THEIRS, where there is one. */
			if (could.size() > 1)
				m_alone->setText(m_alone->text() + QLatin1Char(' ') + tr("Or choose another machine in the list first."));
			/* A `&` in the name shown, not read as the button's key mark. */
			m_alone_put->setText(
			        tr("Put %1 in charge").arg(machine_name(machine_key(*offer)).replace(QLatin1Char('&'), QStringLiteral("&&"))));
		} else if (offer) {
			m_alone->setText(tr("Only %1 is in charge. Were it lost, no other device could take it out or let a new one in: "
			                    "put this device in charge too, there.")
			                         .arg(machine_name(machine)));
		}
	}
	/* NOT WHILE SEVERAL ARE CHOSEN, sec 2355: what is one machine's leaves the list its room. */
	m_alone->setVisible(!m_alone->text().isEmpty() && !m_several);
	m_alone_put->setVisible(!m_alone_peer.isEmpty() && !m_several);
	m_alone_put->setEnabled(!m_jobs.contains(m_alone_peer.toLower()));
}

/* THE KEY A PEER IS IN CHARGE AS, as the last read found it (sec 1949). */
QString fzn_estate_tree::acts_as(const fzn_estate_row &r) const
{
	return m_acts_as.value(r.peer.toLower(), r.peer.toLower());
}

/* THOSE IN CHARGE THAT ARE DEVICES, as the last read found them -- the lost ones not among
 * them: their keys in lower case, `*known` clear where the node would not say. */
QSet<QString> fzn_estate_tree::device_keys(bool *acting, bool *known) const
{
	*acting = m_acting;
	*known = m_roots_known;
	return m_device_keys;
}

QString fzn_estate_tree::alone_said() const { return m_alone->text(); }
QString fzn_estate_tree::alone_offered() const { return m_alone_peer; }

bool fzn_estate_tree::put_in_charge()
{
	const QString peer = m_alone_peer;

	if (peer.size() != 64)
		return false;
	QString name = peer.left(8);
	for (const fzn_estate_row &r : m_rows)
		if (r.peer == peer)
			name = machine_name(machine_key(r));
	const QByteArray key = peer.toLatin1();
	const bool asked = ask_node(peer.toLower(), tr("Put %1 in charge").arg(name), QStringList(),
	                            [key, name](fzn_gui_rpc *r) {
		                            fzn_estate_answer a;
		                            size_t wants = 0;

		                            if (fzn_rpc_root_change_wants(&r->c, 1, key.constData(), (size_t)key.size(), &wants)
		                                != FZN_RPC_OK) {
			                            a.words = tr("Not put in charge: %1").arg(QString::fromUtf8(fzn_gui_rpc_silent(r)));
			                            return a;
		                            }
		                            a.done = true;
		                            /* SIGNED, AND NOT YET IN CHARGE, sec 2034: it was said to be in
		                             * charge where k wanted more. */
		                            if (wants)
			                            a.words = tr("Your vote is in, but %1 is not in charge until %n more of your "
			                                         "devices in charge put it in too: open Estate there and put it in "
			                                         "charge as well.",
			                                         nullptr, (int)wants)
			                                              .arg(name);
		                            else
			                            a.words = tr("%1 is in charge too, as soon as it hears of it: either of them can "
			                                         "take the other out, or let a new device in.")
			                                              .arg(name);
		                            return a;
	                            });
	m_alone_put->setEnabled(!asked);
	return asked;
}

/* A VERSION AS A NUMBER, 0.60 or 0.60.1, to be told apart; 0 for none. */
static qint64 version_rank(const QString &version)
{
	const QStringList parts = version.split(QLatin1Char('.'));
	qint64 rank = 0;

	for (int i = 0; i < 3; i++)
		rank = rank * 10000 + qBound(0, parts.value(i).toInt(), 9999);
	return rank;
}

void fzn_estate_tree::set_rows(const QList<fzn_estate_row> &rows)
{
	/* ONE TAKEN OUT IS NO MACHINE OF THEIRS, sec 2198: the old router in the bin stood among them,
	 * answering, and was offered as the second to put in charge. One lost here stays, as it is
	 * found again or taken out from its row. */
	m_rows.clear();
	for (const fzn_estate_row &r : rows)
		if (!r.out || r.lost || r.self)
			m_rows.append(r);
	/* BY THE NAME IT HAD: marked lost, what it set after the line is undone here, its name among
	 * it, at the moment it must be told apart (fuzzypickles). The name last seen for it stands. */
	for (fzn_estate_row &r : m_rows) {
		if (!r.name.isEmpty())
			m_names.insert(r.peer, r.name);
		else if (r.lost)
			r.name = m_names.value(r.peer);
	}
	m_order.clear();
	m_by_machine.clear();
	for (const fzn_estate_row &r : m_rows) {
		QList<fzn_estate_row> &peers = m_by_machine[machine_key(r)];

		if (peers.isEmpty())
			m_order.append(machine_key(r));
		peers.append(r);
	}
	/* THE NEWEST FUZZNET OF THEM, sec 2355, and what was ticked and is gone. */
	m_newest.clear();
	for (const fzn_estate_row &r : m_rows)
		if (version_rank(r.version) > version_rank(m_newest))
			m_newest = r.version;
	m_ticked.intersect(QSet<QString>(m_order.begin(), m_order.end()));
	m_undone.intersect(QSet<QString>(m_order.begin(), m_order.end()));
	rebuild();
}

void fzn_estate_tree::show_peers(bool peers)
{
	if (peers && m_several)
		choose_several(false);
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
	cells_moved(machine_or_peer);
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
	return actions().contains(text) && why_not(text).isEmpty();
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
	bool self = false, lost = false, wakeable = false;
	int refused = 0;
	for (const fzn_estate_row &r : peers) {
		refused = qMax(refused, r.ring_refused);
		lost = lost || r.lost;
		if (r.heard_s >= 0 && (heard < 0 || r.heard_s < heard))
			heard = r.heard_s;
		if (r.idle_off_s > idle)
			idle = r.idle_off_s;
		holds += r.holds;
		wakeable = wakeable || r.wakeable;
		if (r.held_until > until)
			until = r.held_until;
		self = self || r.self;
	}
	QStringList said;
	if (self)
		said.append(tr("this machine"));
	else if (holds && (heard < 0 || heard >= 180))
		said.append(wakeable ? tr("being switched on") : tr("needed, and to be switched on by hand"));
	else
		said.append(heard_words(heard));
	if (holds)
		said.append(tr("kept on until %1")
		                    .arg(QLocale().toString(QDateTime::fromSecsSinceEpoch(until),
		                                                                    QLocale::ShortFormat)));
	if (refused == FZN_RPC_RING_BARRED)
		said.append(tr("not let make this device ring"));
	else if (refused)
		said.append(tr("not let make this device ring for a while"));
	if (lost)
		said.prepend(tr("marked as lost"));
	if (idle)
		said.append(tr("may switch itself off after %1 idle").arg(fzn_span_words((uint32_t)idle)));
	for (const fzn_estate_row &r : peers)
		if (is_older(r)) {
			said.append(r.version.isEmpty() ? tr("an older fuzznet") : tr("an older fuzznet, %1").arg(r.version));
			break;
		}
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

/* A ROW'S OWN KEY: the machine's, or the peer's behind a mark, as one naming no machine has its own
 * for both. */
static const int ROW_KEY = Qt::UserRole + 2;
/* AND WHETHER IT IS GREYED, as another program's. */
static const int ROW_GREYED = Qt::UserRole + 3;

/* A LEVEL WORD'S RANK, the worst highest: told apart as words, a note was worse than a warning. */
static int level_rank(const QString &level)
{
	static const QStringList up{ QStringLiteral("note"), QStringLiteral("warning"), QStringLiteral("error"),
		                     QStringLiteral("critical") };

	return (int)up.indexOf(level);
}

/* A ROW AS IT IS TO BE SHOWN: what it is of, and its own columns' words. */
struct fzn_estate_tree::shown {
	QString key, machine, peer;
	bool under = false;  /* a peer under its machine */
	bool greyed = false; /* another program's */
	QStringList words;   /* of the tree's own columns */
	int worth = 0;       /* how bad its alarms are, to sort by */
};

/* THE ROWS TO SHOW, in the node's order, from what the tree holds: nothing of the widget. */
QList<fzn_estate_tree::shown> fzn_estate_tree::to_show() const
{
	QList<shown> out;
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
		if (r.ring_refused)
			n += QObject::tr(", not let make this device ring");
		return n;
	};
	auto add = [&](const QString &key, const QString &machine, const QString &peer, bool under, bool greyed,
	               const QStringList &words) {
		shown w;

		w.key = key;
		w.machine = machine;
		w.peer = peer;
		w.under = under;
		w.greyed = greyed;
		w.words = words;
		out.append(w);
	};

	if (m_allow_all)
		add(QStringLiteral("*"), QString(), QString(), false, false, QStringList{ tr("All machines") });
	if (m_peer_view) {
		for (const fzn_estate_row &r : m_rows)
			if ((m_program.isEmpty() || r.program == m_program) && is_shown(machine_key(r)))
				add(QLatin1Char('+') + r.peer, machine_key(r), r.peer, false, false,
				    QStringList{ peer_name(r), r.self ? tr("this one") : heard_words(r.heard_s), alarms_words(r.alarms, r.worst),
				                 machine_key(r), r.program, r.address });
		return out;
	}
	for (const QString &m : m_order) {
		const QList<fzn_estate_row> &peers = *m_by_machine.constFind(m);
		bool any_of_program = m_program.isEmpty();
		int alarms = 0;
		QString worst, name;
		for (const fzn_estate_row &r : peers) {
			any_of_program = any_of_program || r.program == m_program;
			alarms += r.alarms;
			if (!r.worst.isEmpty() && (worst.isEmpty() || level_rank(r.worst) > level_rank(worst)))
				worst = r.worst;
			if (name.isEmpty() && !r.name.isEmpty())
				name = r.name;
		}
		/* A MACHINE RUNNING NONE OF THE PROGRAM'S PEERS is left out. */
		if (!any_of_program || !is_shown(m))
			continue;
		add(m, m, QString(), false, false,
		    QStringList{ name.isEmpty() ? tr("no name, %1").arg(m.left(8)) : name, machine_state(peers), alarms_words(alarms, worst) });
		out.last().worth = alarms ? (level_rank(worst) + 1) * 100000 + qMin(alarms, 99999) : 0;
		for (const fzn_estate_row &r : peers) {
			if (flat())
				break;
			/* ANOTHER PROGRAM'S PEER, greyed under its machine. */
			add(QLatin1Char('+') + r.peer, m, r.peer, true, !m_program.isEmpty() && r.program != m_program,
			    QStringList{ peer_name(r), r.self ? tr("this one") : heard_words(r.heard_s), alarms_words(r.alarms, r.worst) });
		}
	}
	return out;
}

/* THE PROGRAM'S CELLS OF A ROW, and what an action answered (sec 1992): a machine with no state
 * of its own shows its worst peer's, so that it sorts by what is wrong anywhere on it. */
void fzn_estate_tree::own_cells(QTreeWidgetItem *it)
{
	const int first_own = m_peer_view ? 6 : 3;
	const QString peer = it->data(0, Qt::UserRole + 1).toString(), machine = it->data(0, Qt::UserRole).toString();
	const QString key = (peer.isEmpty() ? machine : peer).toLower();
	/* A STATE IN ITS WORD AND COLOUR, its rank kept to sort by. */
	auto put_state = [&](int column, int state, const QString &text) {
		const QColor ink[] = { QColor(0, 120, 0), fzn_dim(palette()), QColor(170, 100, 0), QColor(190, 0, 0) };
		const int st = qBound(0, state, 3);
		const QString word = st == 3 ? tr("Critical") : st == 2 ? tr("Warning") : st == 1 ? tr("Unknown") : tr("OK");

		it->setText(column, text.isEmpty() ? word : tr("%1: %2").arg(word, text));
		if (!it->data(0, ROW_GREYED).toBool())
			it->setForeground(column, QBrush(fzn_readable(ink[st], palette().color(QPalette::Base))));
		it->setData(column, qtkit_sorted_item::k_value, st);
	};

	if (key.isEmpty())
		return;
	const auto cells = m_cells.value(key);
	const auto states = m_states.value(key);
	for (auto c = cells.constBegin(); c != cells.constEnd(); ++c) {
		if (c.key() < 0 || c.key() >= m_columns.size())
			continue;
		if (states.contains(c.key()))
			put_state(first_own + c.key(), states.value(c.key()), c.value().first);
		else
			it->setText(first_own + c.key(), severity_word(c.value().second) + c.value().first);
	}
	for (int c = 0; peer.isEmpty() && !m_states.isEmpty() && c < m_columns.size(); c++) {
		int worst = -1;
		QString text;

		if (cells.contains(c))
			continue;
		for (const fzn_estate_row &r : m_by_machine.value(machine)) {
			const auto theirs = m_states.value(r.peer.toLower());
			if (theirs.contains(c) && theirs.value(c) > worst) {
				worst = theirs.value(c);
				text = m_cells.value(r.peer.toLower()).value(c).first;
			}
		}
		if (worst >= 0)
			put_state(first_own + c, worst, text);
	}
	if (!m_answers.isEmpty())
		it->setText(first_own + (int)m_columns.size(), m_answers.value(key));
}

/* ONE ROW'S CELLS MOVED, sec 2355: written where they stand, and its machine's with a peer's. Each
 * had the whole list made anew, 56 s for a column of 300 machines. The order and the widths
 * follow once, when the program is done filling. */
void fzn_estate_tree::cells_moved(const QString &machine_or_peer)
{
	const QString key = machine_or_peer.toLower();
	QTreeWidgetItem *it = m_items.value(key), *peer = m_items.value(QLatin1Char('+') + key);

	if (it)
		own_cells(it);
	if (peer)
		own_cells(peer);
	if (peer && peer->parent())
		own_cells(peer->parent());
	if (m_unsettled || (!it && !peer))
		return;
	m_unsettled = true;
	/* FOUR TIMES A SECOND while many are asked: an answer a machine, and each would measure the list. */
	QTimer::singleShot(doing_many() ? 250 : 0, this, [this]() { settle(); });
}

void fzn_estate_tree::settle()
{
	if (!m_unsettled)
		return;
	m_unsettled = false;
	qtkit_keep_place place(m_tree, 0, ROW_KEY);
	{
		const QSignalBlocker quiet(m_tree);
		apply_sort();
	}
	fit_columns();
	place.restore();
}

/*
 * THE LIST AS IT IS TO STAND. Where the rows are those that stood there, in that order, only the
 * words that moved are written (sec 2355): a round that changes when three hundred were heard made
 * six hundred rows anew. Otherwise it is made anew, the reader's place kept.
 */
void fzn_estate_tree::rebuild()
{
	QStringList headers{ tr("Name"), tr("State"), tr("Alarms") };
	if (m_peer_view)
		headers << tr("Machine") << tr("Program") << tr("Reached at");
	headers << m_columns;
	/* WHAT A PROGRAM'S ACTION ANSWERED, once one was asked (sec 1992). */
	if (!m_answers.isEmpty())
		headers << tr("Asked");
	const QList<shown> want = to_show();
	QStringList shape = headers;
	shape << QStringLiteral("%1 %2 %3 %4 %5")
	                 .arg(m_peer_view)
	                 .arg(m_only ? 1 : m_several ? 2 : 0)
	                 .arg(palette().color(QPalette::Base).rgba())
	                 .arg(m_sort_own ? 100 + m_sort_column : m_sort_column)
	                 .arg((int)m_sort_order);
	for (const shown &w : want)
		shape << (w.greyed ? QLatin1Char('-') + w.key : w.key);

	bool moved = false;
	if (shape == m_shape && m_in_order.size() == want.size()) {
		/* TOLD TO THE VIEW ONCE, below, and not a cell at a time: a row is one line whatever
		 * it says, so nothing but the picture moves. */
		const QSignalBlocker quiet(m_tree->model());

		for (int i = 0; i < want.size(); i++) {
			QTreeWidgetItem *it = m_in_order[i];

			for (int c = 0; c < want[i].words.size(); c++)
				if (it->text(c) != want[i].words[c]) {
					it->setText(c, want[i].words[c]);
					moved = true;
				}
			if (!want[i].under && !m_peer_view && !want[i].machine.isEmpty())
				it->setToolTip(0, it->text(0));
			if (want[i].worth)
				it->setData(2, qtkit_sorted_item::k_value, want[i].worth);
			else if (it->data(2, qtkit_sorted_item::k_value).isValid())
				it->setData(2, qtkit_sorted_item::k_value, QVariant());
			if (m_several && !want[i].machine.isEmpty()
			    && m_ticked.contains(want[i].machine) != (it->checkState(0) == Qt::Checked)) {
				it->setCheckState(0, m_ticked.contains(want[i].machine) ? Qt::Checked : Qt::Unchecked);
				moved = true;
			}
		}
		if (!m_cells.isEmpty() || !m_answers.isEmpty()) {
			for (QTreeWidgetItem *it : m_in_order)
				own_cells(it);
			moved = true;
		}
		if (moved) {
			m_tree->viewport()->update();
			m_unsettled = true;
			settle();
		}
	} else {
		/* THE READER'S PLACE KEPT, sec 1820: a machine folded was open again at the next answer
		 * of a round, and a long list back at its top. Known by its key, as two machines may
		 * have one name. */
		qtkit_keep_place place(m_tree, 0, ROW_KEY);
		const QBrush grey(fzn_dim(palette()));
		QTreeWidgetItem *top = nullptr;
		QList<QTreeWidgetItem *> tops;

		/* THE CHOSEN KEPT across the refill: clearing would report no item chosen,
		 * and forget it. */
		{
			const QSignalBlocker quiet(m_tree);
			m_tree->clear();
		}
		m_items.clear();
		m_in_order.clear();
		m_unsettled = false;
		m_tree->setColumnCount(headers.size());
		m_tree->setHeaderLabels(headers);
		m_tree->setRootIsDecorated(!m_peer_view && !flat());
		for (const shown &w : want) {
			QTreeWidgetItem *it;

			if (w.under && top) {
				it = new qtkit_sorted_item(top, w.words);
			} else {
				it = top = new qtkit_sorted_item((QTreeWidget *)nullptr, w.words);
				tops.append(it);
			}
			it->setData(0, Qt::UserRole, w.machine);
			it->setData(0, Qt::UserRole + 1, w.peer);
			it->setData(0, ROW_KEY, w.key);
			if (w.worth)
				it->setData(2, qtkit_sorted_item::k_value, w.worth);
			if (m_several && !w.machine.isEmpty()) {
				it->setFlags(it->flags() | Qt::ItemIsUserCheckable);
				it->setCheckState(0, m_ticked.contains(w.machine) ? Qt::Checked : Qt::Unchecked);
			}
			if (!w.under && !m_peer_view && !w.machine.isEmpty())
				it->setToolTip(0, it->text(0));
			if (w.greyed) {
				it->setData(0, ROW_GREYED, true);
				for (int c = 0; c < headers.size(); c++)
					it->setForeground(c, grey);
			}
			own_cells(it);
			m_items.insert(w.key.toLower(), it);
			m_in_order.append(it);
		}
		/* PUT IN TOGETHER, and opened together: one at a time each measures the list. */
		m_tree->addTopLevelItems(tops);
		m_tree->expandAll();
		m_shape = shape;
		apply_sort();
		fit_columns();
		/* THE CHOSEN FIRST, then where the reader was: choosing it scrolls to it, and took a
		 * reader at the end of a long list back to it at each answer. */
		if (!m_chosen_machine.isEmpty() || !m_chosen_peer.isEmpty())
			choose(m_chosen_peer.isEmpty() ? m_chosen_machine : m_chosen_peer);
		place.restore();
	}
	say_all();
}

/* THE LINE UNDER THE LIST: how many there are, and whether all is well. */
void fzn_estate_tree::say_all()
{
	const QString machines = fzn_count_words(m_order.size(), "machine", "machines");

	offer_sorts();
	const bool many = m_several || !m_find->text().isEmpty() || !m_sorted_out.isEmpty() || m_order.size() > FZN_ESTATE_FIND_PAST;
	m_find->setVisible(many);
	m_sort->setVisible(many);
	m_choose_several->setVisible(many && m_can_ask);
	if (m_several) {
		say_ticked();
		return;
	}
	/* WHAT WAS LOOKED FOR, and how many there are of it. */
	if (!m_find->text().trimmed().isEmpty() || !m_sorted_out.isEmpty()) {
		int shown = 0;

		for (const QString &m : m_order)
			shown += is_shown(m);
		m_status->setText(shown ? tr("%1 of %2 shown.").arg(shown).arg(machines)
		                        : tr("None of %1 shown: none is so.").arg(machines));
		fzn_keep_answer::said(m_status);
		return;
	}
	m_status->setText(m_rows.isEmpty() ? tr("No machine known yet.")
	                  : m_only         ? tr("%1.").arg(machines)
	                  : m_peer_view    ? tr("%1 with %2.").arg(machines, fzn_count_words(m_rows.size(), "peer", "peers"))
	                                   : tr("%1, %2").arg(machines, well_words()));
	fzn_keep_answer::said(m_status); /* the view's own words, not an answer */
}

/* WHETHER ALL IS WELL, in one look (sec 2198): what is to be looked at, and who does not answer
 * now, which of a phone asleep or a laptop shut is no fault. One marked lost is neither. */
QString fzn_estate_tree::well_words() const
{
	int alarms = 0;
	QStringList silent;
	int old = 0;

	for (const QString &m : m_order) {
		bool answers = false;

		old += is_sort(QStringLiteral("older"), m);

		for (const fzn_estate_row &r : *m_by_machine.constFind(m)) {
			alarms += r.alarms;
			answers = answers || r.self || r.lost || (r.heard_s >= 0 && r.heard_s < 180);
		}
		if (!answers)
			silent.append(m);
	}
	QString said = alarms ? tr("%1 to look at.").arg(fzn_count_words(alarms, "alarm", "alarms")) : tr("nothing is wrong.");
	if (old)
		said += QLatin1Char(' ')
		        + (old == 1 ? tr("1 runs an older fuzznet than %1.").arg(m_newest)
		                    : tr("%1 run an older fuzznet than %2.").arg(old).arg(m_newest));
	if (silent.isEmpty())
		return said;
	return said + QLatin1Char(' ')
	       + (silent.size() == 1   ? tr("%1 does not answer now.").arg(machine_name(silent[0]))
	          : silent.size() == 2 ? tr("%1 and %2 do not answer now.").arg(machine_name(silent[0]), machine_name(silent[1]))
	                               : tr("%1 machines do not answer now.").arg(silent.size()));
}

void fzn_estate_tree::choose(const QString &machine_or_peer)
{
	const QString want = machine_or_peer.toLower();
	QTreeWidgetItem *it;

	settle();
	/* NOTHING NAMED IS "All machines" (sec 1820); a peer naming no machine still has its own. */
	it = want.isEmpty() ? m_items.value(QStringLiteral("*")) : m_items.value(QLatin1Char('+') + want);
	if (!it && !want.isEmpty())
		it = m_items.value(want);
	if (it)
		m_tree->setCurrentItem(it);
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

/* IN CHARGE NOW, asked through `r`: the key `peer` is in charge as among the roots (sec 1949). */
static bool fzn_estate_in_charge_now(fzn_gui_rpc *r, const QString &peer)
{
	fzn_estate_facts f;

	fzn_estate_read_roots(r, &f);
	return f.roots.contains(fzn_estate_acts_as(r, peer));
}

/* ---- one among hundreds, and many at once, sec 2355 ---------------------- */

/* ON AN OLDER FUZZNET than the newest any here runs: one that says none is from before they said
 * it, where it was ever heard and another does say. */
bool fzn_estate_tree::is_older(const fzn_estate_row &r) const
{
	return !m_newest.isEmpty() && !r.lost && (r.heard_s >= 0 || !r.version.isEmpty()) && version_rank(r.version) < version_rank(m_newest);
}

bool fzn_estate_tree::is_sort(const QString &sort, const QString &machine) const
{
	const auto peers = m_by_machine.constFind(machine);
	bool any = false, answers = false;

	if (sort.isEmpty())
		return true;
	if (sort == QStringLiteral("undone"))
		return m_undone.contains(machine);
	if (peers == m_by_machine.constEnd())
		return false;
	for (const fzn_estate_row &r : *peers) {
		answers = answers || r.self || r.lost || (r.heard_s >= 0 && r.heard_s < 180);
		any = any || (sort == QStringLiteral("alarms")           ? r.alarms > 0
		              : sort == QStringLiteral("older")          ? is_older(r)
		              : sort.startsWith(QStringLiteral("group:")) ? r.groups.contains(sort.mid(6))
		                                                          : false);
	}
	return sort == QStringLiteral("silent") ? !answers : any;
}

/* EVERY WORD TYPED in something the machine is known by. */
bool fzn_estate_tree::is_found(const QString &machine) const
{
	const QStringList words = m_find->text().simplified().split(QLatin1Char(' '), Qt::SkipEmptyParts);

	for (const QString &w : words) {
		bool has = machine.startsWith(w, Qt::CaseInsensitive);

		for (const fzn_estate_row &r : *m_by_machine.constFind(machine))
			has = has || r.name.contains(w, Qt::CaseInsensitive) || r.program.contains(w, Qt::CaseInsensitive)
			      || r.address.contains(w, Qt::CaseInsensitive) || r.peer.startsWith(w, Qt::CaseInsensitive)
			      || r.version == w || r.groups.join(QLatin1Char(' ')).contains(w, Qt::CaseInsensitive);
		if (!has)
			return false;
	}
	return true;
}

bool fzn_estate_tree::is_shown(const QString &machine) const { return is_sort(m_sorted_out, machine) && is_found(machine); }

void fzn_estate_tree::find(const QString &words)
{
	m_find->setText(words);
}

void fzn_estate_tree::show_only(const QString &sort)
{
	m_sorted_out = sort;
	rebuild();
}

/* THE SORTS THERE ARE SOME OF, each with how many: what is wrong is read there before any is
 * chosen. The one chosen stays, though none is left of it. */
void fzn_estate_tree::offer_sorts()
{
	QList<qtkit_combo_item> items{ { tr("Every machine (%1)").arg(m_order.size()), QString() } };
	QStringList groups;
	int at = 0;
	auto offer = [&](const QString &sort, const QString &words) {
		int n = 0;

		for (const QString &m : m_order)
			n += is_sort(sort, m);
		if (!n && sort != m_sorted_out)
			return;
		if (sort == m_sorted_out)
			at = (int)items.size();
		items.append({ tr("%1 (%2)").arg(words).arg(n), sort });
	};

	offer(QStringLiteral("silent"), tr("Not answering"));
	offer(QStringLiteral("alarms"), tr("With alarms"));
	offer(QStringLiteral("older"), tr("Older fuzznet"));
	offer(QStringLiteral("undone"), tr("Not done"));
	for (const fzn_estate_row &r : m_rows)
		for (const QString &g : r.groups)
			if (!groups.contains(g))
				groups.append(g);
	if (m_sorted_out.startsWith(QStringLiteral("group:")) && !groups.contains(m_sorted_out.mid(6)))
		groups.append(m_sorted_out.mid(6));
	groups.sort();
	for (const QString &g : groups)
		offer(QStringLiteral("group:") + g, tr("Group %1").arg(g));
	(void)qtkit_fill_combo(m_sort, items, at);
}

QStringList fzn_estate_tree::sorts() const
{
	QStringList out;

	for (int i = 0; i < m_sort->count(); i++)
		out.append(m_sort->itemText(i));
	return out;
}

void fzn_estate_tree::choose_several(bool on)
{
	if (!m_can_ask)
		return;
	if (on && m_peer_view)
		show_peers(false);
	m_several = on;
	m_choose_several->setChecked(on);
	m_many->setVisible(on);
	m_add_machine->setVisible(!on && m_can_ask && m_join->isHidden());
	m_alone->setVisible(!on && !m_alone->text().isEmpty());
	m_alone_put->setVisible(!on && !m_alone_peer.isEmpty());
	if (!on) {
		m_ticked.clear();
		if (m_typed) {
			m_typed = nullptr;
			m_edit->hide();
		}
	}
	rebuild();
}

void fzn_estate_tree::tick(const QString &machine, bool on)
{
	if (!m_several || m_ticked.contains(machine) == on || !m_by_machine.contains(machine))
		return;
	if (on)
		m_ticked.insert(machine);
	else
		m_ticked.remove(machine);
	if (QTreeWidgetItem *it = m_items.value(machine.toLower()))
		it->setCheckState(0, on ? Qt::Checked : Qt::Unchecked);
	say_ticked();
}

void fzn_estate_tree::tick_shown(bool on)
{
	int left = 0;

	if (!m_several)
		return;
	if (!on)
		m_ticked.clear();
	for (const QString &m : m_order) {
		bool by_hand = false;

		if (!on || !is_shown(m))
			continue;
		for (const fzn_estate_row &r : *m_by_machine.constFind(m))
			by_hand = by_hand || r.self || r.lost;
		if (by_hand)
			left += !m_ticked.contains(m);
		else
			m_ticked.insert(m);
	}
	rebuild();
	if (left)
		m_status->setText(tr("%1 This machine, and any marked lost, is ticked by hand.").arg(m_status->text()));
}

QStringList fzn_estate_tree::ticked() const
{
	QStringList out;

	for (const QString &m : m_order)
		if (m_ticked.contains(m))
			out.append(m);
	return out;
}

/* HOW MANY ARE TICKED, those not on the screen said: what is done is done to them too. */
void fzn_estate_tree::say_ticked()
{
	const bool doing = doing_many();
	int hidden = 0;

	for (const QString &m : m_ticked)
		hidden += !is_shown(m);
	m_many_do->setText(tr("With the %1 ticked...").arg(m_ticked.size()));
	m_many_do->setEnabled(!m_ticked.isEmpty() && !doing);
	m_many_all->setEnabled(!doing);
	m_many_none->setEnabled(!doing && !m_ticked.isEmpty());
	m_many_stop->setVisible(doing);
	if (doing)
		return; /* the line says how far it has come */
	m_status->setText(m_ticked.isEmpty() ? tr("Tick the machines to do one thing to, or press All shown.")
	                  : hidden           ? tr("%1 ticked, %2 of them not shown.").arg(fzn_count_words(m_ticked.size(), "machine", "machines")).arg(hidden)
	                                     : tr("%1 ticked.").arg(fzn_count_words(m_ticked.size(), "machine", "machines")));
	fzn_keep_answer::said(m_status);
}

bool fzn_estate_tree::doing_many() const { return m_jobs.contains(FZN_ESTATE_JOB_MANY); }

/* THE LINE UNDER THE LIST ASKED FOR WORDS, sec 1946's place for them, for those ticked. */
void fzn_estate_tree::type_for(const QString &label, const QString &hint, std::function<void(const QString &)> with)
{
	m_typed = std::move(with);
	m_edit->setAccessibleName(label);
	m_edit->setPlaceholderText(hint);
	m_edit->clear();
	m_edit->show();
	fzn_type_here(m_edit);
	m_status->setText(tr("%1: type %2, and press Enter.").arg(label, hint));
}

/* WHAT IS DONE TO THOSE TICKED: what one machine's menu has, but what is one machine's alone --
 * where it is, whether it is lost, how it is woken. Taken out is one at a time too, for good as
 * it is. */
QList<fzn_estate_tree::many_act> fzn_estate_tree::many_acts()
{
	QList<many_act> acts;
	auto act = [&acts](const QString &text, std::function<void()> does) {
		acts.append({ text, {}, [does](const QString &) { does(); } });
	};
	const auto type_group = [this]() {
		type_for(tr("Put in a group"), tr("its name, as shop or till-2: a to z, digits, . _ or -"),
		         [this](const QString &name) { (void)group_many(name, true); });
	};
	const auto type_setting = [this]() {
		type_for(tr("Another setting"), tr("its name and what it is to be, as relay/enabled on; the name alone takes it away"),
		         [this](const QString &typed) {
			(void)set_many(typed.section(QLatin1Char(' '), 0, 0), typed.section(QLatin1Char(' '), 1).trimmed());
		});
	};
	act(tr("Turn on"), [this]() { (void)turn_many(true); });
	act(tr("Turn off"), [this]() { (void)turn_many(false); });
	act(tr("Keep it up for an hour"), [this]() { (void)keep_up_many(3600); });
	act(tr("Let it go"), [this]() { (void)let_go_many(); });
	act(tr("Put in a group..."), type_group);
	QStringList groups;

	for (const QString &m : m_ticked)
		for (const fzn_estate_row &r : m_by_machine.value(m))
			for (const QString &g : r.groups)
				if (!groups.contains(g))
					groups.append(g);
	groups.sort();
	for (const QString &g : groups)
		act(tr("Take out of %1").arg(g), [this, g]() { (void)group_many(g, false); });
	for (const fzn_estate_setting &s : m_settings) {
		const QString key = s.key;
		QList<QPair<QString, QString>> values;

		for (int v = 0; v < s.values.size(); v++)
			values.append({ s.words.value(v, s.values[v]), s.values[v] });
		if (!values.isEmpty())
			acts.append({ s.label, values, [this, key](const QString &value) { (void)set_many(key, value); } });
	}
	act(tr("Another setting..."), type_setting);
	return acts;
}

QStringList fzn_estate_tree::many_actions() const
{
	QStringList words;

	for (const many_act &a : const_cast<fzn_estate_tree *>(this)->many_acts())
		words << a.text;
	return words;
}

void fzn_estate_tree::open_many(const QPoint &global)
{
	QMenu menu;
	QList<QPair<QAction *, std::function<void()>>> offered;

	if (m_ticked.isEmpty() || doing_many()) {
		say_ticked();
		return;
	}
	for (const many_act &a : many_acts()) {
		const auto with = a.act;

		if (a.values.isEmpty()) {
			offered.append({ menu.addAction(a.text), [with]() { with(QString()); } });
			continue;
		}
		QMenu *one = menu.addMenu(a.text);
		for (const auto &v : a.values) {
			const QString value = v.second;

			offered.append({ one->addAction(v.first), [with, value]() { with(value); } });
		}
	}
	QPointer<fzn_estate_tree> here(this);
	const QAction *picked = fzn_menu_exec(&menu, m_tree, global);
	if (!here || !picked)
		return;
	for (const auto &a : offered)
		if (a.first == picked) {
			a.second();
			return;
		}
}

/* DONE TO EACH TICKED, a machine at a time on one thread, and each row told as its own is
 * answered (sec 2030's way). `carried` for what the estate carries to a machine, which one that
 * does not answer has once it is back. */
bool fzn_estate_tree::do_many(const QString &text, bool carried, many_fn act)
{
	auto of = std::make_shared<QList<one_of_many>>();
	auto undone = std::make_shared<QStringList>();
	auto why = std::make_shared<QString>();
	auto silent = std::make_shared<int>(0);
	auto halt = std::make_shared<std::atomic<bool>>(false);

	if (!m_can_ask || m_ticked.isEmpty())
		return false;
	if (doing_many()) {
		m_status->setText(tr("Still waiting for its answer to %1").arg(m_jobs.value(FZN_ESTATE_JOB_MANY)->text));
		return false;
	}
	for (const QString &m : ticked()) {
		one_of_many one;

		one.machine = m;
		one.name = machine_name(m);
		for (const fzn_estate_row &r : *m_by_machine.constFind(m))
			one.peers.append(r.peer);
		one.silent = is_sort(QStringLiteral("silent"), m);
		if (text == tr("Turn off") && m_turn_off_why_not)
			one.refused = m_turn_off_why_not(m);
		of->append(one);
	}
	const int all = (int)of->size();
	fzn_estate_tree *self = this; /* touched only by what is posted to it, under its lock */
	std::shared_ptr<life> alive = m_life;
	const bool asked = run(FZN_ESTATE_JOB_MANY, text,
	                       [self, alive, text, act, of, undone, why, silent, carried, all, halt](fzn_gui_rpc *r, const std::atomic<bool> &gone)
	                               -> std::function<void()> {
		int at = 0;

		for (const one_of_many &one : *of) {
			fzn_estate_answer a;

			if (!one.refused.isEmpty())
				a.words = one.refused;
			else if (*halt)
				a.words = tr("not asked: it was stopped");
			else
				a = act(r, one);
			at++;
			if (!a.done) {
				undone->append(one.machine);
				*why = a.words;
			} else if (one.silent) {
				++*silent;
			}
			const QString said = a.done ? a.words : tr("not done: %1").arg(a.words);
			const int refused = (int)undone->size(), now = at;
			std::lock_guard<std::mutex> hold(alive->lock);
			if (fzn_estate_tree *t = alive->tree)
				QMetaObject::invokeMethod(
				        t, [t, one, said, now, all, refused, text]() { t->many_landed(one.machine, said, now, all, refused, text); },
				        Qt::QueuedConnection);
			else
				break;
		}
		auto f = std::make_shared<fzn_estate_facts>();
		if (!gone)
			fzn_estate_fetch(r, f.get());
		return [self, f, text, undone, why, silent, carried, all]() {
			const int done = all - (int)undone->size();
			QString said = undone->isEmpty() ? tr("%1: done on %2.").arg(text, fzn_count_words(all, "machine", "machines"))
			                                 : tr("%1: done on %2 of %3. On the others, which stay ticked: %4")
			                                           .arg(text).arg(done).arg(fzn_count_words(all, "machine", "machines"), *why);

			if (carried && *silent)
				said += QLatin1Char(' ') + (*silent == 1 ? tr("1 of them does not answer now, and has it once it is back.")
				                                         : tr("%1 of them do not answer now, and have it once they are back.").arg(*silent));
			/* THOSE NOT DONE ALONE, so that asking again is one press. */
			self->m_undone = QSet<QString>(undone->begin(), undone->end());
			if (!undone->isEmpty())
				self->m_ticked = self->m_undone;
			if (f->answered)
				self->take(*f);
			else
				self->rebuild();
			self->m_status->setText(said);
			fzn_estate_answer a;
			a.done = undone->isEmpty();
			a.words = said;
			self->told(QString(), text, a);
		};
	});
	if (!asked) {
		m_status->setText(tr("%1: not asked: no thread could be started").arg(text));
		return false;
	}
	m_many_halt = halt;
	m_many_stop->setEnabled(true);
	m_undone.clear();
	for (const one_of_many &one : *of)
		m_answers.insert(one.machine.toLower(), tr("%1: waiting its turn").arg(text));
	rebuild();
	m_status->setText(tr("%1: asked of %2, one at a time.").arg(text, fzn_count_words(all, "machine", "machines")));
	return true;
}

void fzn_estate_tree::many_landed(const QString &machine, const QString &said, int at, int of, int refused, const QString &text)
{
	m_answers.insert(machine.toLower(), tr("%1: %2").arg(text, said));
	cells_moved(machine);
	if (doing_many())
		m_status->setText(refused ? tr("%1: %2 of %3, %4 of them not done.").arg(text).arg(at).arg(of).arg(refused)
		                          : tr("%1: %2 of %3.").arg(text).arg(at).arg(of));
}

/* STOPPED after the machine being asked: what was done stays done, and the rest stay ticked. Not
 * as `stop_asking`, which shows nothing of what comes: how far it came is what is asked here. */
void fzn_estate_tree::stop_many()
{
	if (const auto j = m_jobs.value(FZN_ESTATE_JOB_MANY)) {
		m_many_halt->store(true);
		m_many_stop->setEnabled(false);
		m_status->setText(tr("%1: stopping after the one being asked.").arg(j->text));
	}
}

bool fzn_estate_tree::turn_many(bool on)
{
	return do_many(on ? tr("Turn on") : tr("Turn off"), false, [on](fzn_gui_rpc *r, const one_of_many &one) {
		fzn_estate_answer a;
		size_t held = 0;

		a.done = fzn_rpc_hostup_switch(&r->c, one.peers.value(0).left(16).toLatin1().constData(), on ? 1 : 0, &held) == FZN_RPC_OK;
		a.words = !a.done ? QString::fromUtf8(fzn_gui_rpc_silent(r))
		          : on    ? tr("turned on")
		          : held  ? tr("turned off once %1 on it ends").arg(fzn_count_words((long long)held, "hold", "holds"))
		                  : tr("turned off");
		return a;
	});
}

bool fzn_estate_tree::keep_up_many(qint64 seconds)
{
	if (seconds <= 0)
		return false;
	return do_many(tr("Keep it up for %1").arg(fzn_span_words((uint32_t)seconds)), false, [seconds](fzn_gui_rpc *r, const one_of_many &one) {
		fzn_estate_answer a;

		a.done = fzn_rpc_hostup_add(&r->c, one.peers.value(0).left(16).toLatin1().constData(), "kept-up", (uint64_t)seconds, 0, 0)
		         == FZN_RPC_OK;
		a.words = a.done ? tr("held up") : QString::fromUtf8(fzn_gui_rpc_silent(r));
		return a;
	});
}

bool fzn_estate_tree::let_go_many()
{
	return do_many(tr("Let it go"), false, [](fzn_gui_rpc *r, const one_of_many &one) {
		fzn_estate_answer a;

		a.done = fzn_rpc_hostup_remove(&r->c, one.peers.value(0).left(16).toLatin1().constData(), "kept-up", nullptr) == FZN_RPC_OK;
		a.words = a.done ? tr("let go") : QString::fromUtf8(fzn_gui_rpc_silent(r));
		return a;
	});
}

/* `value` OF `key` ON EACH OF `peers`, asked through `r`: whether every one took it, and why not. */
static bool fzn_estate_set_on(fzn_gui_rpc *r, const QString &peer, const QString &key, const QString &value, QString *why)
{
	const QByteArray arg = (value.isEmpty() ? QStringLiteral("setting host=%1 %2").arg(peer, key)
	                                        : QStringLiteral("setting host=%1 %2 %3").arg(peer, key, value))
	                               .toUtf8();
	const char *rest = nullptr;
	size_t rest_len = 0;

	if (fzn_rpc_node(&r->c, value.isEmpty() ? "remove" : "set", arg.constData(), (size_t)arg.size(), &rest, &rest_len) == FZN_RPC_OK)
		return true;
	*why = QString::fromUtf8(fzn_gui_rpc_silent(r));
	return false;
}

bool fzn_estate_tree::set_many(const QString &key, const QString &value)
{
	static const QRegularExpression a_key(QStringLiteral("^[a-z0-9][a-z0-9/._-]{0,63}$"));

	if (!a_key.match(key).hasMatch() || value.contains(QLatin1Char('\n'))) {
		m_status->setText(tr("Not set: a setting's name is as relay/enabled, and what it is to be comes after it."));
		return false;
	}
	return do_many(key, true, [key, value](fzn_gui_rpc *r, const one_of_many &one) {
		fzn_estate_answer a;

		a.done = true;
		for (const QString &peer : one.peers)
			a.done = fzn_estate_set_on(r, peer, key, value, &a.words) && a.done;
		if (a.done)
			a.words = value.isEmpty() ? tr("taken away") : tr("set to %1").arg(value);
		return a;
	});
}

bool fzn_estate_tree::group_many(const QString &typed, bool in)
{
	static const QRegularExpression a_name(QStringLiteral("^[a-z0-9._-]{1,32}$"));
	const QString name = typed.trimmed().toLower();

	if (!a_name.match(name).hasMatch()) {
		m_status->setText(tr("No group is called that: a name is a to z, digits, . _ or -, 32 at most."));
		return false;
	}
	return do_many(in ? tr("Put in %1").arg(name) : tr("Take out of %1").arg(name), true,
	               [name, in](fzn_gui_rpc *r, const one_of_many &one) {
		               fzn_estate_answer a;

		               a.done = true;
		               for (const QString &peer : one.peers) {
			               /* AS IT STANDS NOW, and not as the list last had it: the whole value is written,
			                * and what another window or a command put there since would go. */
			               static const std::atomic<bool> never(false);
			               static const QString of(QStringLiteral("group/member"));
			               const auto now = fzn_estate_read_settings(r, { peer }, { of }, never);

			               if (!now.contains(peer)) {
				               a.done = false;
				               a.words = tr("its groups could not be read");
				               continue;
			               }
			               QStringList groups = now.value(peer).value(of).split(QLatin1Char(' '), Qt::SkipEmptyParts);

			               if (groups.contains(name) == in)
				               continue;
			               if (in)
				               groups.append(name);
			               else
				               groups.removeAll(name);
			               a.done = fzn_estate_set_on(r, peer, QStringLiteral("group/member"), groups.join(QLatin1Char(' ')), &a.words) && a.done;
		               }
		               if (a.done)
			               a.words = in ? tr("put in") : tr("taken out");
		               return a;
	               });
}

/* WHAT IS STILL TO DO, said with what was done: the mark binds this device
 * alone, and a thief's removals from before the line are not undone by it. */
bool fzn_estate_tree::mark_lost(qint64 ago_s, bool keep_nothing)
{
	const fzn_estate_row *row = chosen_row();

	if (!row || row->self || !m_can_ask)
		return false;
	const QString peer = row->peer;
	const QByteArray key = peer.toLatin1();
	const quint64 since = ago_s > 0 ? (quint64)(QDateTime::currentSecsSinceEpoch() - ago_s) : 0;
	auto told = std::make_shared<fzn_rpc_lost_told_t>();
	auto was_in_charge = std::make_shared<bool>(false);
	auto alone = std::make_shared<size_t>(0);
	const QStringList of_machine = chosen_peers();
	const auto binary = m_binary;
	void *const binary_ctx = m_binary_ctx;
	return ask_node(
	        chosen_target_key(), tr("Lost or stolen"), chosen_peers(),
	        [key, since, keep_nothing, told, was_in_charge, alone, peer, of_machine, binary, binary_ctx](fzn_gui_rpc *r) {
		        fzn_estate_answer a;

		        /* IN CHARGE AS IT IS MARKED, for the lower k offered when it is taken out (lower_offered). */
		        *was_in_charge = fzn_estate_in_charge_now(r, peer);
		        /* WHAT ONLY IT HAS, sec 2215: read before the mark, after which it counts for nothing. */
		        if (binary) {
			        r->c.binary_answer = binary;
			        r->c.binary_ctx = binary_ctx;
		        }
		        for (const QString &p : of_machine)
			        *alone += fzn_rpc_library_sole_of(
			                &r->c, (const uint8_t *)QByteArray::fromHex(p.toLatin1()).leftJustified(32, 0).constData());
		        if (fzn_rpc_lost_mark(&r->c, key.constData(), since, keep_nothing ? 1 : 0, told.get()) != FZN_RPC_OK) {
			        a.words = tr("Not marked as lost: %1").arg(QString::fromUtf8(fzn_gui_rpc_silent(r)));
			        return a;
		        }
		        a.done = true;
		        return a;
	        },
	        [this, told, was_in_charge, alone, peer](fzn_estate_answer *a) {
		        if (*was_in_charge)
			        m_in_charge_when_lost.insert(peer);
		        else
			        m_in_charge_when_lost.remove(peer);
		        if (!a->done)
			        return;
		        /* WHAT IS LEFT TO DO, by who is in charge now: taking out for every device is one in
		         * charge's to do, and where none is left, nobody's but by the way back (fuzzypickles'
		         * walk of the day something goes wrong, item 4, which found the words naming what
		         * could not be). */
		        QStringList said{ tr("Marked as lost on this device, which lets it in no more.") };
		        if (!told->roots) {
			        m_way_out.insert(peer);
			        said.append(no_one_left_words());
		        } else if (told->acting)
			        said.append(tr("If it will not turn up, take it out for all your devices: press it again. Until "
			                       "then, do the same on each of your other devices."));
		        else
			        said.append(tr("If it will not turn up, take it out for all your devices on one of them that is in "
			                       "charge: this one is not. Until then, do the same on each of your other devices."));
		        if (told->removals)
			        said.append(tr("It took the estate from %1 of yours before that time, which still counts: choose "
			                       "an earlier time to undo it.")
			                            .arg(fzn_count_words((long long)told->removals, "device", "devices")));
		        if (*alone)
			        said.append(tr("It alone had %1 of your library: they are in a backup of that device, or gone with it.")
			                            .arg(fzn_count_words((long long)*alone, "file", "files")));
		        a->words = said.join(QLatin1Char(' '));
	        });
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

/* FROM WHAT THE LAST READ FOUND, as the menu is opened: nothing is asked of the node here. */
unsigned fzn_estate_tree::lower_offered() const
{
	const fzn_estate_row *row = chosen_row();

	if (!row || row->self || !m_k_known || !m_fewer || m_fewer >= m_k)
		return 0;
	/* MARKED LOST HERE, it is listed among the roots no more: as it was when marked. */
	return (row->lost && m_in_charge_when_lost.contains(row->peer)) || in_charge(row) ? m_fewer : 0;
}

/* AS THE KEY IT IS IN CHARGE AS (sec 1949): a device that joined acts as a root key of its own,
 * which it says in `host/acts-as`; its host key, for one that does not say. */
bool fzn_estate_tree::in_charge(const fzn_estate_row *row) const { return row && m_roots.contains(acts_as(*row)); }

QStringList fzn_estate_tree::others_in_charge(const fzn_estate_row *out) const
{
	QStringList names;

	for (const fzn_estate_row &r : m_rows)
		if (!r.self && !r.lost && r.peer != out->peer && in_charge(&r))
			names.append(r.name.isEmpty() ? tr("the device %1").arg(r.peer.left(8)) : r.name);
	return names;
}

bool fzn_estate_tree::take_out(unsigned lower_to, bool in_use)
{
	const fzn_estate_row *row = chosen_row();

	if (!row || row->self || (!row->lost && !in_use) || !m_can_ask)
		return false;
	const bool lost = row->lost;
	const QByteArray key = QByteArray::fromHex(row->peer.toLatin1());
	if (key.size() != 32)
		return false;
	/* THE OTHERS IN CHARGE, before the answer: whom a removal that waits names (sec 2026), read
	 * here from the rows shown, as the job's thread touches none. */
	const QStringList others = others_in_charge(row);
	const QString name = row->name.isEmpty() ? tr("The device %1").arg(row->peer.left(8)) : row->name;
	return ask_node(chosen_target_key(), lost ? tr("It will not turn up") : tr("I no longer use it"), chosen_peers(), [key, lower_to, others, name, lost](fzn_gui_rpc *r) {
		fzn_estate_answer a;
		size_t voted = 0, refused = 0, waiting = 0, wants = 0;
		unsigned now = 0;

		if (fzn_rpc_machine_revoke_waiting(&r->c, reinterpret_cast<const uint8_t *>(key.constData()), &voted, &refused,
		                                   &waiting, &wants)
		    != FZN_RPC_OK) {
			QString why = QString::fromUtf8(fzn_gui_rpc_silent(r)).trimmed();
			if (!why.isEmpty() && !why.endsWith(QLatin1Char('.')))
				why.append(QLatin1Char('.'));
			a.words = lost ? tr("Not taken out: %1 It is refused on this device and no other.").arg(why) : tr("Not taken out: %1").arg(why);
			return a;
		}
		QStringList said;
		/* VOTED OUT AND IN CHARGE STILL, sec 2026: it was said to be taken out. */
		if (waiting) {
			const int more = (int)(wants ? wants : 1u);

			said.append(others.isEmpty()
			                    ? tr("Your vote is in, but %1 stays in charge until %n more of your devices in charge take "
			                         "it out too.", nullptr, more).arg(name)
			                    : tr("Your vote is in, but %1 stays in charge until %n more of your devices in charge take "
			                         "it out too: %2. Each is told as it hears of this; open Estate there and take it out as well.",
			                         nullptr, more)
			                              .arg(name, others.join(tr(" or "))));
		}
		if (refused)
			said.append(tr("Taken out but for %n program(s) of it: try those again.", nullptr, (int)refused));
		else if (!waiting)
			said.append(tr("Taken out: your other devices hear of it at once, or as each is next on."));
		if (lower_to) {
			if (fzn_rpc_trusted_k_set(&r->c, lower_to, &now) != FZN_RPC_OK)
				said.append(tr("Fewer devices were not made enough: %1").arg(QString::fromUtf8(fzn_gui_rpc_silent(r))));
			else if (now == lower_to)
				said.append(tr("From now on %n of your devices in charge are enough to change who is.", nullptr,
				               (int)lower_to));
			else
				said.append(tr("That %n device(s) be enough is asked: it holds once your other devices in charge ask it "
				               "too.",
				               nullptr, (int)lower_to));
		}
		a.done = true;
		a.words = said.join(QLatin1Char(' '));
		return a;
	});
}

void fzn_estate_tree::on_shown(std::function<void()> shown) { m_on_shown = std::move(shown); }

void fzn_estate_tree::on_map(std::function<void(const QString &, const QString &)> open) { m_on_map = std::move(open); }

/* THE CHOSEN MACHINE'S PEER WHOSE POSITION IS THE NEWEST HELD HERE, or null for none. */
const fzn_estate_row *fzn_estate_tree::placed_row() const
{
	const QStringList peers = chosen_peers();
	const fzn_estate_row *newest = nullptr;

	for (const fzn_estate_row &r : m_rows)
		if (r.placed_s && peers.contains(r.peer) && (!newest || r.placed_s > newest->placed_s))
			newest = &r;
	return newest;
}

bool fzn_estate_tree::show_on_map()
{
	const fzn_estate_row *row = placed_row();

	if (!row)
		return false;
	if (m_on_map) {
		m_on_map(machine_key(*row), row->peer);
		return true;
	}
	if (QDesktopServices::openUrl(fzn_map_link(row->lat_e7, row->lon_e7, machine_name(machine_key(*row)))))
		return true;
	m_status->setText(tr("Nothing here opens a map."));
	return false;
}

int fzn_estate_tree::refuses_ring(QString *key) const
{
	int held = 0;

	for (const fzn_estate_row &r : m_rows) {
		if ((m_chosen_peer.isEmpty() ? machine_key(r) != m_chosen_machine : r.peer != m_chosen_peer) || r.ring_refused <= held)
			continue;
		held = r.ring_refused;
		if (key)
			*key = r.peer;
	}
	return held;
}

bool fzn_estate_tree::let_ring()
{
	QString peer;

	if (!refuses_ring(&peer) || !m_can_ask)
		return false;
	const QByteArray key = peer.toLatin1();
	return ask_node(chosen_target_key(), tr("Let it make this device ring again"), chosen_peers(), [key](fzn_gui_rpc *r) {
		fzn_estate_answer a;

		if (fzn_rpc_ring_bar(&r->c, key.constData(), 0) != FZN_RPC_OK) {
			a.words = tr("Still refused: %1").arg(QString::fromUtf8(fzn_gui_rpc_silent(r)));
			return a;
		}
		a.done = true;
		a.words = tr("It may make this device ring again.");
		return a;
	});
}

bool fzn_estate_tree::rings() const
{
	const fzn_estate_row *row = chosen_row();

	return row && m_ringing.contains(row->peer.toLower());
}

bool fzn_estate_tree::ring(bool on) { return ask_ring(on ? 1 : 0); }
bool fzn_estate_tree::ring_all_the_same() { return ring_refused_there() && ask_ring(2); }

bool fzn_estate_tree::ring_refused_there() const
{
	const fzn_estate_row *row = chosen_row();

	/* ONE MARKED LOST hears nothing that is set here, this among it. */
	return row && !row->self && !row->lost && m_ring_refused.contains(row->peer.toLower());
}

/* HOW IT ANSWERED, kept where it refuses, for what is offered of it; and what is said of that. */
QString fzn_estate_tree::ring_said(const QString &peer, const fzn_rpc_ring_t &r)
{
	const bool refused = r.state == FZN_RPC_RING_DENIED || (r.state == FZN_RPC_RING_ENDED && r.left_s);

	if (!refused) {
		m_ring_refused.remove(peer);
		return fzn_ring_words(r);
	}
	m_ring_refused.insert(peer);
	return tr("%1 If this device is in charge of your devices, it can make it ring all the same.").arg(fzn_ring_words(r));
}

bool fzn_estate_tree::ask_ring(int how)
{
	const bool on = how != 0;
	const fzn_estate_row *row = chosen_row();

	if (!row || row->self || !m_can_ask)
		return false;
	const QByteArray key = row->peer.toLatin1();
	const QString peer = row->peer.toLower(), target = chosen_target_key();
	const QString what = how == 2 ? tr("Make it ring all the same") : on ? tr("Make it ring") : tr("Stop it ringing");
	auto answered = std::make_shared<fzn_rpc_ring_t>();
	const bool asked = ask_node(target, what, QStringList(), [key, on, how, answered](fzn_gui_rpc *r) {
		fzn_estate_answer a;
		fzn_rpc_ring_t &now = *answered;

		if ((how == 2 ? fzn_rpc_ring_insist(&r->c, key.constData(), &now)
		     : on     ? fzn_rpc_ring_start(&r->c, key.constData(), &now)
		              : fzn_rpc_ring_stop(&r->c, key.constData())) != FZN_RPC_OK) {
			a.words = (on ? tr("Not asked to ring: %1") : tr("It may still ring: %1")).arg(QString::fromUtf8(fzn_gui_rpc_silent(r)));
			return a;
		}
		a.done = true;
		a.words = on ? fzn_ring_words(now) : tr("It is told to ring no more.");
		return a;
	}, [this, peer, target, on, answered](fzn_estate_answer *a) {
		if (!a->done)
			return;
		if (on)
			a->words = ring_said(peer, *answered);
		if (on)
			m_ringing.insert(peer, target);
		m_ring_tick->start();
	});
	return asked;
}

/* HOW THOSE ASKED FROM HERE STAND, read off the window's thread; said on the row, and on the line
 * under the list where it changed for the one chosen. */
bool fzn_estate_tree::read_rings()
{
	if (m_ringing.isEmpty()) {
		m_ring_tick->stop();
		return false;
	}
	if (m_jobs.contains(FZN_ESTATE_JOB_RINGS))
		return false;
	fzn_estate_tree *self = this; /* touched only by what lands, on the window's thread */
	return run(FZN_ESTATE_JOB_RINGS, tr("Reading what rings"),
	           [self](fzn_gui_rpc *r, const std::atomic<bool> &) -> std::function<void()> {
		           auto got = std::make_shared<std::vector<fzn_rpc_ring_t>>();
		           const bool answered = fzn_rpc_ring_list(
		                                         &r->c,
		                                         [](void *ctx, const fzn_rpc_ring_t *one) {
			                                         static_cast<std::vector<fzn_rpc_ring_t> *>(ctx)->push_back(*one);
		                                         },
		                                         got.get())
		                                 == FZN_RPC_OK;

		           return [self, got, answered]() {
			           bool changed = false;
			           QString of_chosen;

			           if (!answered)
				           return;
			           for (const QString &peer : self->m_ringing.keys()) {
				           const QString target = self->m_ringing.value(peer);
				           const fzn_rpc_ring_t *found = nullptr;

				           for (const fzn_rpc_ring_t &one : *got)
					           if (!one.here && peer == QLatin1String(one.key))
						           found = &one;
				           const QString words = found ? self->ring_said(peer, *found) : QString();
				           if (!found || found->state >= FZN_RPC_RING_ENDED)
					           self->m_ringing.remove(peer);
				           const QString said = tr("%1: %2").arg(tr("Make it ring"), words);
				           if (!found || self->m_jobs.contains(target) || self->m_answers.value(target) == said)
					           continue;
				           self->m_answers.insert(target, said);
				           changed = true;
				           if (target == self->chosen_target_key())
					           of_chosen = words;
			           }
			           if (self->m_ringing.isEmpty())
				           self->m_ring_tick->stop();
			           if (changed)
				           self->rebuild();
			           if (!of_chosen.isEmpty())
				           self->m_status->setText(of_chosen);
		           };
	           });
}

bool fzn_estate_tree::mark_found()
{
	const fzn_estate_row *row = chosen_row();

	if (!row || row->self || !m_can_ask)
		return false;
	const QByteArray key = row->peer.toLatin1();
	return ask_node(chosen_target_key(), tr("It was found"), chosen_peers(), [key](fzn_gui_rpc *r) {
		fzn_estate_answer a;
		fzn_rpc_lost_told_t told;

		if (fzn_rpc_lost_found(&r->c, key.constData(), &told) != FZN_RPC_OK) {
			a.words = tr("Still marked as lost: %1").arg(QString::fromUtf8(fzn_gui_rpc_silent(r)));
			return a;
		}
		a.done = true;
		a.words = tr("No longer marked as lost on this device. Do the same on each device you marked it on.");
		return a;
	});
}

bool fzn_estate_tree::keep_up(qint64 seconds)
{
	const QByteArray target = chosen_target().toLatin1();
	if (target.isEmpty() || seconds <= 0 || !m_can_ask)
		return false;
	const QString text = seconds == 3600 ? tr("Keep it up for an hour") : tr("Keep it up for %1").arg(fzn_span_words((uint32_t)seconds));
	return ask_node(chosen_target_key(), text, chosen_peers(), [target, seconds](fzn_gui_rpc *r) {
		fzn_estate_answer a;

		if (fzn_rpc_hostup_add(&r->c, target.constData(), "kept-up", (uint64_t)seconds, 0, 0) != FZN_RPC_OK) {
			a.words = tr("Not held: %1").arg(QString::fromUtf8(fzn_gui_rpc_silent(r)));
			return a;
		}
		a.done = true;
		a.words = tr("Held up for %1; it is woken if it is off.").arg(fzn_span_words((uint32_t)seconds));
		return a;
	});
}

bool fzn_estate_tree::turn(bool on)
{
	const QByteArray target = chosen_target().toLatin1();
	if (target.isEmpty() || !m_can_ask)
		return false;
	/* NOT ASKED where it could only be refused (sec 1992): said why instead. */
	const QString why = on ? QString() : why_not(tr("Turn off"));
	if (!why.isEmpty()) {
		m_status->setText(tr("Not turned off: %1").arg(why));
		return false;
	}
	/* SILENT, and nothing says how it is switched on from afar: a person has to. */
	const QStringList peers = chosen_peers();
	const QString name = machine_name(chosen_machine());
	qint64 heard = -1;
	bool wakeable = false, self = false;
	for (const fzn_estate_row &r : m_rows)
		if (peers.contains(r.peer)) {
			self = self || r.self;
			wakeable = wakeable || r.wakeable;
			if (r.heard_s >= 0 && (heard < 0 || r.heard_s < heard))
				heard = r.heard_s;
		}
	const bool by_hand = !self && !wakeable && (heard < 0 || heard >= 180);
	return ask_node(chosen_target_key(), on ? tr("Turn on") : tr("Turn off"), chosen_peers(), [target, on, by_hand, name](fzn_gui_rpc *r) {
		fzn_estate_answer a;
		size_t held = 0;

		if (fzn_rpc_hostup_switch(&r->c, target.constData(), on ? 1 : 0, &held) != FZN_RPC_OK) {
			a.words = (on ? tr("Not turned on: %1") : tr("Not turned off: %1")).arg(QString::fromUtf8(fzn_gui_rpc_silent(r)));
			return a;
		}
		a.done = true;
		a.words = on && by_hand ? tr("%1 does not answer, and nothing says how it is switched on from afar: switch it on by hand. "
		                             "It is kept on from then. Settings has how, for the next time.")
		                                  .arg(name)
		          : on ? tr("Turned on: woken if it is off, and kept up until turned off.")
		          : held ? tr("Not switched off: %1 keep it up, and are followed.")
		                           .arg(fzn_count_words((long long)held, "hold", "holds"))
		                 : tr("Turned off: it switches itself off now.");
		return a;
	});
}

bool fzn_estate_tree::let_go()
{
	const QByteArray target = chosen_target().toLatin1();
	if (target.isEmpty() || !m_can_ask)
		return false;
	return ask_node(chosen_target_key(), tr("Let it go"), chosen_peers(), [target](fzn_gui_rpc *r) {
		fzn_estate_answer a;

		if (fzn_rpc_hostup_remove(&r->c, target.constData(), "kept-up", nullptr) != FZN_RPC_OK) {
			a.words = tr("Not let go: %1").arg(QString::fromUtf8(fzn_gui_rpc_silent(r)));
			return a;
		}
		a.done = true;
		a.words = tr("Let go. It may switch itself off once nothing holds it.");
		return a;
	});
}

/* ---- asked off the window's thread, sec 2030 ----------------------------- */

/*
 * ASKED ON A THREAD, ANSWERED BY A QUEUED CALL (the holder, 2026-12-06: lock the window only for
 * short work that cannot normally fail; netcfgd, 20261225T0100Z): `work` runs on a thread of its
 * own with a client of its own on the tree's ask, touches no widget, and gives back what the
 * window does with what it found, which is posted to the tree and run from its event loop. The
 * job is kept by `key` until then; stopped, or asked again in its place, what it found is not
 * shown. Whether a thread could be started.
 */
bool fzn_estate_tree::run(const QString &key, const QString &text, work_fn work)
{
	auto j = std::make_shared<job>();
	auto rpc = std::make_shared<fzn_gui_rpc>();
	std::shared_ptr<life> alive = m_life;

	j->key = key;
	j->text = text;
	fzn_gui_rpc_init(rpc.get(), m_ask, m_ask_ctx);
	/* A PROGRAM'S OWN ASK, unless it said it may be called on these threads (ask_from_threads):
	 * diskcfgd's answers from its own rows, which only its window may read. Each line is handed
	 * to the window and asked there, the job waiting for it as for the node. On the node's socket
	 * the client asks it itself, and the callback is not called at all. */
	std::shared_ptr<hand> handed;
	if (m_ask && !m_ask_threads && !rpc->c.node_socket[0]) {
		handed = std::make_shared<hand>();
		handed->ask = m_ask;
		handed->ctx = m_ask_ctx;
		handed->alive = alive;
		handed->j = j;
		rpc->c.answer = window_answer;
		rpc->c.answer_ctx = handed.get();
	}
	m_jobs.insert(key, j);
	try {
		std::thread([j, rpc, alive, handed, work]() {
			std::function<void()> land;
			try {
				land = work(rpc.get(), j->stop);
			} catch (...) {
				land = nullptr; /* said as failed on the way where it lands */
			}
			std::lock_guard<std::mutex> hold(alive->lock);
			if (fzn_estate_tree *t = alive->tree)
				QMetaObject::invokeMethod(
				        t, [t, j, land]() { t->landed(j, land); }, Qt::QueuedConnection);
		}).detach();
	} catch (...) {
		m_jobs.remove(key);
		return false;
	}
	return true;
}

/* A LINE ASKED ON THE WINDOW'S THREAD for a job (sec 2030): posted there, and waited for here
 * until it is answered, the person stops waiting, or the tree is gone. */
int fzn_estate_tree::window_answer(void *ctx, const char *verb, const char *arg, size_t arg_len, uint8_t *reply,
                                   size_t reply_cap, size_t *reply_len)
{
	struct waited {
		std::mutex lock;
		std::condition_variable cv;
		bool done = false;
		std::vector<char> out;
	};
	auto *h = static_cast<hand *>(ctx);
	auto w = std::make_shared<waited>();
	char line[FZN_RPC_REPLY_MAX];
	const int n = arg_len ? snprintf(line, sizeof line, "%s %.*s", verb, (int)arg_len, arg)
	                      : snprintf(line, sizeof line, "%s", verb);

	if (n < 0 || (size_t)n >= sizeof line)
		return FZN_RPC_ERR_MALFORMED;
	{
		std::lock_guard<std::mutex> hold(h->alive->lock);
		fzn_estate_tree *t = h->alive->tree;
		if (!t)
			return FZN_RPC_ERR_SEND_FAILED;
		const std::string asked(line);
		const std::shared_ptr<job> j = h->j;
		const fzn_notebook_view_ask_t ask = h->ask;
		void *const ask_ctx = h->ctx;
		QMetaObject::invokeMethod(
		        t,
		        [w, j, ask, ask_ctx, asked, reply_cap]() {
			        std::vector<char> got(reply_cap);
			        /* STOPPED BEFORE IT WAS ASKED: not asked at all. */
			        const size_t len = j->stop ? 0 : ask(ask_ctx, asked.c_str(), got.data(), reply_cap);

			        got.resize(qMin(len, reply_cap));
			        std::lock_guard<std::mutex> hold(w->lock);
			        w->out = std::move(got);
			        w->done = true;
			        w->cv.notify_all();
		        },
		        Qt::QueuedConnection);
	}
	for (;;) {
		{
			std::unique_lock<std::mutex> hold(w->lock);
			if (w->cv.wait_for(hold, std::chrono::milliseconds(50), [&]() { return w->done; }))
				break;
		}
		if (h->j->stop)
			return FZN_RPC_ERR_SEND_FAILED;
		std::lock_guard<std::mutex> hold(h->alive->lock);
		if (!h->alive->tree)
			return FZN_RPC_ERR_SEND_FAILED;
	}
	std::lock_guard<std::mutex> hold(w->lock);
	size_t got = w->out.size();
	if (!got)
		return FZN_RPC_ERR_SEND_FAILED;
	memcpy(reply, w->out.data(), got);
	while (got && (reply[got - 1] == '\n' || reply[got - 1] == '\r'))
		got--;
	*reply_len = got;
	return FZN_RPC_OK;
}

void fzn_estate_tree::ask_from_threads(bool safe) { m_ask_threads = safe; }

void fzn_estate_tree::landed(const std::shared_ptr<job> &j, const std::function<void()> &land)
{
	if (j->stop || m_jobs.value(j->key) != j)
		return;
	m_jobs.remove(j->key);
	m_alone_put->setEnabled(!m_jobs.contains(m_alone_peer.toLower()));
	if (land) {
		land();
		if (m_on_shown)
			m_on_shown();
		return;
	}
	m_answers.insert(j->key, tr("%1: it failed on the way").arg(j->text));
	rebuild();
	m_status->setText(m_answers.value(j->key));
	if (j->answers) {
		fzn_estate_answer failed;
		failed.words = tr("it failed on the way");
		told(j->key, j->text, failed);
	}
	if (m_on_shown)
		m_on_shown();
}

/* AN ACTION'S ANSWER, LANDED AND SHOWN (sec 2057): told to the program last, the row no longer
 * asked of, so that it may ask the next from here. */
void fzn_estate_tree::told(const QString &key, const QString &text, const fzn_estate_answer &answer)
{
	if (m_on_answered)
		m_on_answered(key, text, answer);
}

void fzn_estate_tree::on_answered(std::function<void(const QString &, const QString &, const fzn_estate_answer &)> answered)
{
	m_on_answered = std::move(answered);
}

QList<fzn_estate_row> fzn_estate_tree::rows() const { return m_rows; }

QList<fzn_estate_row> fzn_estate_tree::peers_of(const QString &machine) const
{
	QList<fzn_estate_row> out;

	for (const fzn_estate_row &r : m_rows)
		if (!QString::compare(machine_key(r), machine, Qt::CaseInsensitive))
			out.append(r);
	return out;
}

/* A BUILT-IN ASKED OF THE NODE for a row (sec 2030): `act` runs on the job's thread and says in
 * the status line's words what came of it; there the rows are read again, and the settings of
 * `settings_of`, and all of it lands on the row asked of by its key, though the rows were made anew
 * meanwhile. `then`, where given, runs on the window's thread before the words are said. */
bool fzn_estate_tree::ask_node(const QString &key, const QString &text, const QStringList &settings_of,
                               std::function<fzn_estate_answer(fzn_gui_rpc *)> act,
                               std::function<void(fzn_estate_answer *)> then)
{
	if (key.isEmpty() || !m_can_ask)
		return false;
	if (m_jobs.contains(key)) {
		m_status->setText(tr("Still waiting for its answer to %1").arg(m_jobs.value(key)->text));
		return false;
	}
	QStringList keys;
	for (const fzn_estate_setting &s : m_settings)
		keys.append(s.key);
	fzn_estate_tree *self = this; /* touched only by what lands, on the window's thread */
	const bool asked = run(key, text, [self, key, text, act, then, settings_of, keys](fzn_gui_rpc *r, const std::atomic<bool> &stop)
	                                          -> std::function<void()> {
		auto a = std::make_shared<fzn_estate_answer>(act(r));
		auto f = std::make_shared<fzn_estate_facts>();
		auto values = std::make_shared<QHash<QString, QHash<QString, QString>>>();

		if (!stop) {
			fzn_estate_fetch(r, f.get());
			*values = fzn_estate_read_settings(r, settings_of, keys, stop);
		}
		return [self, key, text, a, f, values, then]() {
			if (then)
				then(a.get());
			for (auto v = values->constBegin(); v != values->constEnd(); ++v)
				self->m_setting_values.insert(v.key(), v.value());
			self->m_answers.insert(key, tr("%1: %2").arg(text, a->words));
			if (f->answered)
				self->take(*f);
			else
				self->rebuild();
			self->m_status->setText(a->words);
			self->told(key, text, *a);
		};
	});
	if (!asked) {
		m_status->setText(tr("%1: not asked: no thread could be started").arg(text));
		return false;
	}
	m_jobs.value(key)->answers = true;
	m_answers.insert(key, tr("%1: asking...").arg(text));
	rebuild();
	m_status->setText(tr("%1: asked, waiting for its answer.").arg(text));
	if (m_on_shown)
		m_on_shown();
	return true;
}

bool fzn_estate_tree::busy() const { return !m_jobs.isEmpty(); }

/* THE CHOSEN MACHINE'S SETTINGS, read off the window's thread as it is chosen: once for each
 * machine chosen anew, the menu ticking none until they land. */
void fzn_estate_tree::read_settings_later()
{
	const QString machine = chosen_machine();
	const QStringList peers = chosen_peers();

	if (!m_can_ask || m_settings.isEmpty() || peers.isEmpty() || machine == m_settings_for)
		return;
	m_settings_for = machine;
	QStringList keys;
	for (const fzn_estate_setting &s : m_settings)
		keys.append(s.key);
	fzn_estate_tree *self = this; /* touched only by what lands, on the window's thread */
	(void)run(FZN_ESTATE_JOB_SETTINGS, tr("Reading its settings"),
	          [self, peers, keys](fzn_gui_rpc *r, const std::atomic<bool> &stop) -> std::function<void()> {
		          auto values = std::make_shared<QHash<QString, QHash<QString, QString>>>(
		                  fzn_estate_read_settings(r, peers, keys, stop));
		          return [self, values]() {
			          for (auto v = values->constBegin(); v != values->constEnd(); ++v)
				          self->m_setting_values.insert(v.key(), v.value());
		          };
	          });
}

bool fzn_estate_tree::settings_read() const
{
	const QStringList peers = chosen_peers();

	for (const QString &peer : peers)
		if (!m_setting_values.contains(peer))
			return false;
	return !peers.isEmpty();
}

QStringList fzn_estate_tree::lines() const
{
	const_cast<fzn_estate_tree *>(this)->settle(); /* in the order the last cells filled give */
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
		words << (rings() ? tr("Stop it ringing") : tr("Make it ring"));
	if (ring_refused_there() && !rings())
		words << tr("Make it ring all the same");
	if (row && refuses_ring())
		words << tr("Let it make this device ring again");
	if (placed_row())
		words << tr("Show on a map");
	if (row && !row->self)
		words << (row->lost ? tr("It was found") : tr("Lost or stolen..."));
	if (row && !row->self)
		words << (row->lost ? tr("It will not turn up...") : tr("I no longer use it..."));
	for (const auto &a : m_actions)
		words << a.first;
	for (const asked_action &a : m_asked_actions)
		words << a.text;
	if (asking())
		words << tr("Stop waiting for its answer");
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

/* AS THE LAST READ FOUND IT (sec 2030): read off the window's thread as the machine is chosen and
 * after each setting set; nothing is asked of the node here. */
QString fzn_estate_tree::setting(const QString &key) const
{
	for (const QString &peer : chosen_peers()) {
		const QString value = m_setting_values.value(peer).value(key);

		if (!value.isEmpty())
			return value;
	}
	return QString();
}

bool fzn_estate_tree::set_setting(const QString &key, const QString &value)
{
	const QStringList peers = chosen_peers();

	if (peers.isEmpty() || key.contains(QLatin1Char(' ')) || value.contains(QLatin1Char('\n')) || !m_can_ask)
		return false;
	return ask_node(chosen_target_key(), tr("Settings"), peers, [peers, key, value](fzn_gui_rpc *r) {
		fzn_estate_answer a;
		int refused = 0;
		QString why;

		for (const QString &peer : peers) {
			const QByteArray arg = (value.isEmpty() ? QStringLiteral("setting host=%1 %2").arg(peer, key)
			                                        : QStringLiteral("setting host=%1 %2 %3").arg(peer, key, value))
			                               .toUtf8();
			const char *rest = nullptr;
			size_t rest_len = 0;

			if (fzn_rpc_node(&r->c, value.isEmpty() ? "remove" : "set", arg.constData(), (size_t)arg.size(), &rest,
			                 &rest_len)
			    != FZN_RPC_OK) {
				refused++;
				why = QString::fromUtf8(fzn_gui_rpc_silent(r));
			}
		}
		a.done = refused == 0;
		a.words = refused ? tr("Not set on %n of its programs: %1", nullptr, refused).arg(why)
		                  : value.isEmpty() ? tr("Taken away on the machine.") : tr("Set on the machine.");
		return a;
	});
}

/* ---- sec 1992: what a program needs of the list ------------------------ */

/* THE MACHINE CHOSEN, by its 16 hex digits: a peer chosen is on its machine. */
QString fzn_estate_tree::chosen_machine() const
{
	if (!m_chosen_peer.isEmpty())
		for (const fzn_estate_row &r : m_rows)
			if (r.peer == m_chosen_peer)
				return machine_key(r);
	return m_chosen_machine;
}

/* GREYED, AND SAID WHY: as a tip where a pointer rests, and in the status line as the menu's
 * row is reached -- by a pointer, keys or a reader -- since a phone shows no tips. */
void fzn_estate_tree::grey(QMenu *menu, QAction *action, const QString &why)
{
	(void)menu;
	action->setEnabled(false);
	action->setToolTip(why);
	action->setStatusTip(why);
}

QString fzn_estate_tree::why_not(const QString &text) const
{
	if (text == tr("Turn off") && m_can_ask && m_turn_off_why_not) {
		const QString machine = chosen_machine();
		const QString why = machine.isEmpty() ? QString() : m_turn_off_why_not(machine);
		if (!why.isEmpty())
			return why;
	}
	/* A BUILT-IN WAITS while the row is being asked something (sec 2030), as a program's does. */
	const QStringList built_in{ tr("Turn on"), tr("Turn off"), tr("Keep it up for an hour"), tr("Let it go"),
		                    tr("Let it make this device ring again"),
		                    tr("Make it ring"), tr("Stop it ringing"), tr("Make it ring all the same"), tr("Lost or stolen..."), tr("It was found"), tr("It will not turn up..."),
		                    tr("I no longer use it...") };
	if (m_can_ask && built_in.contains(text) && asking())
		return tr("Still waiting for its answer to %1").arg(m_jobs.value(chosen_target_key())->text);
	for (int i = 0; i < m_actions.size(); i++)
		if (m_actions[i].first == text && !runs_here(m_action_where.value(i)))
			return tr("%1 does not run on this machine").arg(m_action_where.value(i));
	for (const asked_action &a : m_asked_actions)
		if (a.text == text) {
			if (!runs_here(a.program))
				return tr("%1 does not run on this machine").arg(a.program);
			if (asking())
				return tr("Still waiting for its answer to %1").arg(m_jobs.value(chosen_target_key())->text);
		}
	return QString();
}

void fzn_estate_tree::set_turn_off_why_not(std::function<QString(const QString &)> why_not)
{
	m_turn_off_why_not = std::move(why_not);
}

void fzn_estate_tree::set_state(const QString &machine_or_peer, int column, fzn_estate_state state, const QString &text)
{
	m_cells[machine_or_peer.toLower()][column] = qMakePair(text, 0);
	m_states[machine_or_peer.toLower()][column] = (int)state;
	cells_moved(machine_or_peer);
}

void fzn_estate_tree::sort_by(int column, bool worst_first)
{
	m_sort_column = column;
	m_sort_own = column >= 0;
	m_sort_order = worst_first ? Qt::DescendingOrder : Qt::AscendingOrder;
	rebuild();
}

/* THE ROWS IN THE ORDER CHOSEN, "All machines" kept first. */
void fzn_estate_tree::apply_sort()
{
	const int first_own = m_peer_view ? 6 : 3;
	const int section = m_sort_column < 0 ? -1 : m_sort_own ? first_own + m_sort_column : m_sort_column;

	if (section < 0 || section >= m_tree->columnCount()) {
		m_tree->header()->setSortIndicatorShown(false);
		return;
	}
	QTreeWidgetItem *all = nullptr;
	if (m_allow_all && m_tree->topLevelItemCount())
		all = m_tree->takeTopLevelItem(0);
	m_tree->header()->setSortIndicatorShown(true);
	m_tree->sortItems(section, m_sort_order);
	if (all)
		m_tree->insertTopLevelItem(0, all);
}

void fzn_estate_tree::add_choice(const fzn_estate_choice &choice) { m_choices.append(choice); }

QString fzn_estate_tree::choice(const QString &key) const
{
	const QString machine = chosen_machine();

	for (const fzn_estate_choice &c : m_choices)
		if (c.key == key && !machine.isEmpty() && c.read) {
			const QString v = c.read(machine);
			return v == QStringLiteral("yes") || v == QStringLiteral("no") ? v : QString();
		}
	return QString();
}

/* THE THREE WAYS IN WORDS: the default says what it is on this machine today, and why. */
QStringList fzn_estate_tree::choice_words(const QString &key) const
{
	const QString machine = chosen_machine();
	QList<fzn_estate_row> peers;

	for (const fzn_estate_row &r : m_rows)
		if (machine_key(r) == machine)
			peers.append(r);
	for (const fzn_estate_choice &c : m_choices)
		if (c.key == key) {
			QString why;
			const bool yes = c.derived && c.derived(machine, peers, &why);
			const QString is = yes ? tr("yes") : tr("no");

			return { why.isEmpty() ? tr("Default (%1)").arg(is) : tr("Default (%1: %2)").arg(is, why), tr("Yes"),
				 tr("No") };
		}
	return QStringList();
}

bool fzn_estate_tree::set_choice(const QString &key, const QString &value)
{
	const QString machine = chosen_machine();

	if (machine.isEmpty() || (!value.isEmpty() && value != QStringLiteral("yes") && value != QStringLiteral("no")))
		return false;
	for (const fzn_estate_choice &c : m_choices) {
		if (c.key != key)
			continue;
		QString why;
		if (!c.write || !c.write(machine, value, &why)) {
			m_status->setText(tr("%1 not changed on %2: %3")
			                          .arg(c.label, machine_name(machine), why.isEmpty() ? tr("the program would not keep it") : why));
			return false;
		}
		const QStringList words = choice_words(key);
		rebuild();
		m_status->setText(value.isEmpty() ? tr("%1 on %2: following the default, %3.").arg(c.label, machine_name(machine),
		                                                                                    words.value(0))
		                                  : tr("%1 on %2: %3, whatever the default.").arg(c.label, machine_name(machine),
		                                                                                    value == QStringLiteral("yes") ? tr("yes") : tr("no")));
		return true;
	}
	return false;
}

/* THE KEY ASKED OF: the chosen peer, or the chosen machine. */
QString fzn_estate_tree::chosen_target_key() const
{
	return (m_chosen_peer.isEmpty() ? m_chosen_machine : m_chosen_peer).toLower();
}

void fzn_estate_tree::add_asked_action(const QString &program, const QString &text, fzn_estate_ask_fn ask)
{
	m_asked_actions.append({ program, text, std::move(ask) });
}

bool fzn_estate_tree::asking() const
{
	const QString key = chosen_target_key();
	return !key.isEmpty() && m_jobs.contains(key);
}

QString fzn_estate_tree::asked(const QString &machine_or_peer) const { return m_answers.value(machine_or_peer.toLower()); }

/* A PROGRAM'S ACTION, asked off the window's thread as every built-in is (sec 2030): the program's
 * ask may wait on another machine for as long as it takes; stopped, the thread is told and left
 * to end by itself, its answer not shown. */
bool fzn_estate_tree::ask_action(const QString &text)
{
	const QString key = chosen_target_key(), machine = chosen_machine(), peer = m_chosen_peer;
	const asked_action *one = nullptr;

	for (const asked_action &a : m_asked_actions)
		if (a.text == text)
			one = &a;
	if (!one || key.isEmpty() || !why_not(text).isEmpty() || !one->ask)
		return false;
	fzn_estate_tree *self = this; /* touched only by what lands, on the window's thread */
	const fzn_estate_ask_fn ask = one->ask;
	const bool asked = run(key, text, [self, ask, key, text, machine, peer](fzn_gui_rpc *, const std::atomic<bool> &stop)
	                                          -> std::function<void()> {
		fzn_estate_answer a;
		try {
			a = ask(machine, peer, stop);
		} catch (...) {
			a.done = false;
			a.words = QStringLiteral("it failed on the way");
		}
		return [self, key, text, a]() {
			const QString said = a.done ? (a.words.isEmpty() ? tr("%1: done").arg(text) : tr("%1: done: %2").arg(text, a.words))
			                            : tr("%1: refused: %2").arg(text, a.words.isEmpty() ? tr("no reason given") : a.words);
			self->m_answers.insert(key, said);
			self->rebuild();
			self->m_status->setText(said);
			self->told(key, text, a);
		};
	});
	if (!asked) {
		m_answers.insert(key, tr("%1: not asked: no thread could be started").arg(text));
		rebuild();
		m_status->setText(m_answers.value(key));
		return false;
	}
	m_jobs.value(key)->answers = true;
	m_answers.insert(key, tr("%1: asking...").arg(text));
	rebuild();
	m_status->setText(tr("%1: asked of %2, waiting for its answer.").arg(text, machine_name(machine)));
	return true;
}

/* STOPPED WAITING for what the chosen row is asked: said there at once, and its answer, when it
 * comes, not shown. */
void fzn_estate_tree::stop_asking()
{
	const QString key = chosen_target_key();
	const auto j = m_jobs.value(key);

	if (!j)
		return;
	j->stop = true;
	m_jobs.remove(key);
	m_answers.insert(key, tr("%1: stopped waiting; it may still be done there").arg(j->text));
	rebuild();
	m_alone_put->setEnabled(!m_jobs.contains(m_alone_peer.toLower()));
	m_status->setText(m_answers.value(key));
}

/* ---- joining, sec 1992 -------------------------------------------------- */

void fzn_estate_tree::show_join(bool shown)
{
	if (!m_can_ask)
		return;
	m_join->setVisible(shown);
	m_add_machine->setVisible(!shown);
	if (!shown)
		return;
	fzn_type_here(m_join_paste);
	if (joining() || !m_join_key->text().isEmpty())
		return;
	/* THIS MACHINE'S KEY TO GIVE, its prekey record in hex, read off the window's thread. */
	m_join_key->setPlaceholderText(tr("Reading this machine's key..."));
	fzn_estate_tree *self = this; /* touched only by what lands, on the window's thread */
	const bool asked = run(FZN_ESTATE_JOB_JOIN, tr("Reading this machine's key"),
	         [self](fzn_gui_rpc *r, const std::atomic<bool> &) -> std::function<void()> {
		         fzn_rpc_host_join_request_resp_t req;
		         QString key, why;

		         if (fzn_rpc_host_join_request(&r->c, nullptr, 0, nullptr, 0, &req) != FZN_RPC_OK)
			         why = tr("This machine's key could not be read: %1").arg(QString::fromUtf8(fzn_gui_rpc_silent(r)));
		         else
			         key = QString::fromLatin1(QByteArray(reinterpret_cast<const char *>(req.blob), (int)req.blob_len).toHex());
		         return [self, key, why]() {
			         self->m_join_key->setPlaceholderText(QString());
			         self->m_join_key->setText(key);
			         self->join_step_done(why.isEmpty() ? tr("This machine's key is below: copy it, and give it on a "
			                                                 "machine the others know.")
			                                              : why);
		         };
	         });
	if (asked)
		join_waiting(tr("Reading this machine's key..."));
	else
		m_join_key->setPlaceholderText(QString());
}

QString fzn_estate_tree::join_key() const { return m_join_key->text(); }

/* LET IN, on a machine the others know: "KEY [HOST:PORT]", HOST:PORT where this one is reached
 * when it says nowhere yet. Asked off the window's thread; the line to give back on the new one
 * is shown beside it once it is answered. Whether it was asked. */
bool fzn_estate_tree::admit(const QString &given)
{
	QStringList words = given.simplified().split(QLatin1Char(' '), Qt::SkipEmptyParts);
	if (!words.isEmpty() && words.first() == QStringLiteral("ok"))
		words.removeFirst(); /* pasted with the node's answer */
	const QByteArray record = QByteArray::fromHex(words.value(0).toLatin1());
	const QByteArray own = words.value(1).toUtf8();

	if (words.isEmpty() || words.size() > 2 || record.size() * 2 != words.value(0).size()) {
		m_status->setText(tr("Not let in: that is not a machine's key. Add a machine on the new one shows the key to give "
		                     "here."));
		return false;
	}
	if (joining() || !m_can_ask)
		return false;
	fzn_estate_tree *self = this; /* touched only by what lands, on the window's thread */
	const bool asked = run(FZN_ESTATE_JOB_JOIN, tr("Letting it in"),
	                       [self, record, own](fzn_gui_rpc *r, const std::atomic<bool> &) -> std::function<void()> {
		                       std::vector<char> card(FZN_RPC_JOIN_APPROVAL_BLOB_LEN + 1);
		                       int says_where = 0;
		                       QString line, why;

		                       if (fzn_rpc_host_join_admit(&r->c, reinterpret_cast<const uint8_t *>(record.constData()),
		                                                   (size_t)record.size(), own.constData(), (size_t)own.size(),
		                                                   card.data(), card.size(), &says_where)
		                           != FZN_RPC_OK)
			                       why = tr("Not let in: %1").arg(QString::fromUtf8(fzn_gui_rpc_silent(r)));
		                       else
			                       line = QString::fromLatin1(card.data());
		                       return [self, line, why, says_where]() {
			                       if (line.isEmpty()) {
				                       self->join_step_done(why);
				                       return;
			                       }
			                       self->m_join_answer->setText(line);
			                       self->m_join_answer->show();
			                       if (auto *copy = self->m_join->findChild<QPushButton *>(
			                                   QStringLiteral("estate_join_copy_answer")))
				                       copy->show();
			                       self->join_step_done(
			                               says_where ? tr("Let in. On the new machine, within a day, paste the line below "
			                                               "and join.")
			                                          : tr("Let in, but this machine says nowhere it is reached. On the new "
			                                               "machine, paste the line below with where this one is reached "
			                                               "after it, as HOST PORT, and join."));
		                       };
	                       });
	if (asked)
		join_waiting(tr("Letting it in: waiting for the node's answer..."));
	return asked;
}

/* JOINED, on the new machine: the line given there, "CARD [HOST PORT]" or "CARD HOST:PORT".
 * Handed to the node and then waited for, all off the window's thread -- the node starting again
 * in place under the estate's user, then another machine answering -- for at most a minute and a
 * quarter; the list read again each second, and taken as it ends. */
bool fzn_estate_tree::join(const QString &given)
{
	QStringList words = given.simplified().split(QLatin1Char(' '), Qt::SkipEmptyParts);
	if (!words.isEmpty() && words.first() == QStringLiteral("ok"))
		words.removeFirst();
	QString host, port;
	if (words.size() == 2 && words[1].contains(QLatin1Char(':'))) {
		host = words[1].section(QLatin1Char(':'), 0, -2);
		port = words[1].section(QLatin1Char(':'), -1);
	} else if (words.size() == 3) {
		host = words[1];
		port = words[2];
	}
	bool port_ok = true;
	const unsigned port_n = port.isEmpty() ? 0u : port.toUInt(&port_ok);
	if (words.isEmpty() || !words[0].startsWith(QStringLiteral("FZN4:")) || words.size() > 3
	    || (words.size() > 1 && (host.isEmpty() || !port_ok || !port_n || port_n > 65535))) {
		m_status->setText(tr("Not joined: give the line the other machine gave, with where it is reached after it where it "
		                     "said to, as HOST PORT."));
		return false;
	}
	if (joining() || !m_can_ask)
		return false;
	const QByteArray card = words[0].toLatin1(), host8 = host.toUtf8();
	const QString where = host.isEmpty() ? tr("the place the line names") : host;
	fzn_estate_tree *self = this; /* touched only by what lands, on the window's thread */
	const bool asked = run(
	        FZN_ESTATE_JOB_JOIN, tr("Joining"),
	        [self, card, host8, port_n, where](fzn_gui_rpc *r, const std::atomic<bool> &stop) -> std::function<void()> {
		        std::array<uint8_t, 32> before{};
		        auto f = std::make_shared<fzn_estate_facts>();
		        QString said;

		        if (fzn_rpc_host_join_install_begin(&r->c, reinterpret_cast<const uint8_t *>(card.constData()),
		                                            (size_t)card.size(), host8.constData(), (size_t)host8.size(), port_n,
		                                            before.data())
		            != FZN_RPC_OK) {
			        said = tr("Not joined: %1").arg(QString::fromUtf8(fzn_gui_rpc_silent(r)));
			        return [self, said]() { self->join_step_done(said); };
		        }
		        /* STARTED AGAIN under the estate's user: asked each tenth of a second for fifteen seconds. */
		        for (int waited = 0; waited < 15000 && !stop; waited += 100) {
			        int joined = 0;
			        (void)fzn_rpc_device_joined(&r->c, before.data(), &joined);
			        if (joined || !fzn_estate_wait(100, stop))
				        break;
		        }
		        /* ANOTHER MACHINE HEARD: the list read again each second, for a minute. */
		        for (int waited = 0; said.isEmpty() && waited < 60000 && !stop; waited += 1000) {
			        fzn_estate_facts now;

			        fzn_estate_fetch(r, &now);
			        if (now.answered) {
				        *f = now;
				        QString own;
				        for (const fzn_estate_row &row : f->rows)
					        if (row.self)
						        own = fzn_estate_machine_of(row);
				        for (const fzn_estate_row &row : f->rows)
					        if (said.isEmpty() && !row.self && fzn_estate_machine_of(row) != own && row.heard_s >= 0
					            && row.heard_s < 180)
						        said = tr("Joined: this machine and %1 read each other.")
						                       .arg(fzn_estate_name_in(f->rows, fzn_estate_machine_of(row)));
			        }
			        if (said.isEmpty())
				        (void)fzn_estate_wait(1000, stop);
		        }
		        if (said.isEmpty())
			        said = tr("Joined, and no other machine has answered in a minute. Is %1 right, and is its UDP port let "
			                  "through there? The node goes on trying; the list says when one answers.")
			                       .arg(where);
		        return [self, f, said]() {
			        if (f->answered)
				        self->take(*f);
			        self->join_step_done(said);
		        };
	        });
	if (asked)
		join_waiting(tr("Joining: waiting for the other machine to answer..."));
	return asked;
}

/* WAITED FOR, in the join panel: its button stops waiting. */
void fzn_estate_tree::join_waiting(const QString &words)
{
	m_join_go->setText(tr("Stop waiting"));
	m_join_go->setEnabled(true);
	m_status->setText(words);
}

/* WHAT IS PASTED, OFFERED: a card joined, a key let in, and nothing else. */
void fzn_estate_tree::offer_join()
{
	const QString t = m_join_paste->text().trimmed();
	const bool card = t.contains(QStringLiteral("FZN4:")) /* a card, FZN_PROVISION_TEXT_PREFIX */;
	const bool key = !card && QRegularExpression(QStringLiteral("^(ok\\s+)?[0-9a-fA-F]{100,2000}(\\s+\\S+)?$")).match(t).hasMatch();
	m_join_go->setText(card ? tr("Join") : tr("Let it in"));
	m_join_go->setEnabled(card || key);
}

void fzn_estate_tree::join_step_done(const QString &words)
{
	offer_join();
	m_status->setText(words);
}

bool fzn_estate_tree::joining() const { return m_jobs.contains(FZN_ESTATE_JOB_JOIN); }

void fzn_estate_tree::stop_joining()
{
	const auto j = m_jobs.value(FZN_ESTATE_JOB_JOIN);

	if (!j)
		return;
	j->stop = true;
	m_jobs.remove(FZN_ESTATE_JOB_JOIN);
	m_join_key->setPlaceholderText(QString());
	join_step_done(j->text == tr("Joining") ? tr("Stopped waiting. The node goes on joining; the list says when the other "
	                                             "machine answers.")
	                                        : tr("Stopped waiting for the node's answer to %1.").arg(j->text.toLower()));
}

/* WHAT WAS PASTED, done: stopped where it is waited for, a card joined, a key let in. */
void fzn_estate_tree::join_pasted()
{
	if (joining()) {
		stop_joining();
		return;
	}
	const QString t = m_join_paste->text().trimmed();
	if (t.contains(QStringLiteral("FZN4:")))
		(void)join(t);
	else
		(void)admit(t);
}
