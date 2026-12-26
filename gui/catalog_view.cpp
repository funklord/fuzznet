/* See catalog_view.h. */
#include "catalog_view.h"
#include "answer_near.h"
#include "combo.h"
#include "compact.h"
#include "long_work.h"
#include "phone_layout.h"
#include "plain_label.h"
#include "rpc_ask.h"
#include "size_words.h"
#include <qtkit/qtkit_sheet.h>

extern "C" {
#include "../file_catalog/file_catalog.h"
#include "../session/aead_monocypher.h"
#include "../session/hash_monocypher.h"
#include "../session/random_system.h"
}

#include <QBoxLayout>
#include <QCheckBox>
#include <QDateTime>
#include <QDir>
#include <QFileDialog>
#include <QHash>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QLocale>
#include <QProgressBar>
#include <QPushButton>
#include <QResizeEvent>
#include <QSignalBlocker>
#include <QTableWidget>
#include <QTimer>

#include <algorithm>
#include <atomic>
#include <mutex>
#include <thread>
#include <vector>

#include <errno.h>
#include <stdlib.h>
#include <string.h>

/* PATHS READ IN ONE STEP of the event loop: a few milliseconds' work, so the
 * window answers between them however large the version. */
#define STEP_ITEMS 2048u
/* HOW OFTEN WHERE A PULL STANDS IS ASKED, while one of this view's runs. */
#define PULL_TICK_MS 1000

/* ONE RESTORE IN THE PROGRAM AT A TIME: node/files, which gives a version's
 * bytes back, keeps buffers of its own that two threads would share. */
static std::mutex g_restoring;

/* WHAT A RESTORE COULD NOT SET, as the library said it on its thread; put
 * in words on the window's. */
struct catalog_unset {
	QString path, detail;
	int what, error;
};

struct fzn_gui_catalog {
	fzn_hash_ops_t hash;
	fzn_aead_ops_t aead;
	fzn_random_ops_t rng;
	fzn_file_catalog_store_t store;
	bool open = false;
	QString dir, root;

	/* THE VERSIONS, newest first; read once each, as a version is never
	 * written over: kept by store and number across refreshes. */
	struct version {
		uint64_t number = 0, made_us = 0, paths = 0, unread = 0, own = 0, base = 0;
		bool damaged = false;
		QString why;
	};
	QList<version> all;
	QHash<QString, version> known;
	uint64_t next = 0; /* the version being read, counting down */
	bool counting = false;

	/* A READING OF ONE VERSION, or of two side by side. */
	enum { NONE, VERSIONS, PATHS, CHANGES, UNSET } mode = NONE;
	fzn_file_catalog_reader_t a, b;
	bool a_open = false, b_open = false;
	fzn_file_catalog_entry_t *ea = nullptr, *eb = nullptr;
	int ra = 0, rb = 0;
	uint64_t na = 0, nb = 0, done = 0, of = 0, found = 0;
	fzn_long_work *read = nullptr;
	/* WHETHER EACH IS UNDER WAY, said by the view: a long work still counts
	 * itself running inside the step that ends it. */
	bool reading = false, restoring = false;

	/* A RESTORE, on its thread. */
	std::thread worker;
	std::atomic<bool> stop_asked{ false }, finished{ false };
	std::mutex lock;
	fzn_file_catalog_restore_progress_t progress;
	std::vector<catalog_unset> unset;
	fzn_file_catalog_err_t err = FZN_FILE_CATALOG_OK;
	fzn_file_catalog_restore_result_t result;
	QByteArray target, store_dir;
	uint64_t number = 0;
	fzn_long_work *restore = nullptr;

	/* WHAT THE NODE SAID. */
	std::vector<fzn_rpc_catalog_watch_t> watches;
	std::vector<fzn_rpc_catalog_grant_t> grants;
	struct host {
		QString name;
		uint8_t key[32];
	};
	QList<host> hosts;
	QStringList extra; /* stores the person named, or a pull made */

	/* A PULL THIS VIEW ASKED FOR, until it ends. */
	bool pulling = false;
	QString pull_root, pull_into, pull_host;
};

/* ------------------------------------------------------------ words */

static QString type_words(fzn_file_catalog_type_t t)
{
	switch (t) {
	case FZN_FILE_CATALOG_REGULAR: return fzn_catalog_view::tr("file");
	case FZN_FILE_CATALOG_DIRECTORY: return fzn_catalog_view::tr("folder");
	case FZN_FILE_CATALOG_SYMLINK: return fzn_catalog_view::tr("symlink");
	case FZN_FILE_CATALOG_CHAR_DEVICE: return fzn_catalog_view::tr("character device");
	case FZN_FILE_CATALOG_BLOCK_DEVICE: return fzn_catalog_view::tr("block device");
	case FZN_FILE_CATALOG_FIFO: return fzn_catalog_view::tr("fifo");
	case FZN_FILE_CATALOG_SOCKET: return fzn_catalog_view::tr("socket");
	}
	return QStringLiteral("?");
}

static QString step_words(int step)
{
	switch (step) {
	case FZN_FILE_CATALOG_STEP_PATH: return fzn_catalog_view::tr("not read");
	case FZN_FILE_CATALOG_STEP_NAMES: return fzn_catalog_view::tr("the names in it not read");
	case FZN_FILE_CATALOG_STEP_XATTRS: return fzn_catalog_view::tr("its extended attributes not read");
	case FZN_FILE_CATALOG_STEP_FLAGS: return fzn_catalog_view::tr("its inode flags not read");
	case FZN_FILE_CATALOG_STEP_CONTENT: return fzn_catalog_view::tr("its bytes not read");
	case FZN_FILE_CATALOG_STEP_CHANGED: return fzn_catalog_view::tr("its bytes changed while read");
	}
	return QStringLiteral("?");
}

static QString diff_words(uint32_t d)
{
	static const struct {
		uint32_t bit;
		const char *word;
	} WORDS[] = {
		{ FZN_FILE_CATALOG_DIFF_TYPE, QT_TRANSLATE_NOOP("fzn_catalog_view", "type") },
		{ FZN_FILE_CATALOG_DIFF_MODE, QT_TRANSLATE_NOOP("fzn_catalog_view", "mode") },
		{ FZN_FILE_CATALOG_DIFF_OWNER, QT_TRANSLATE_NOOP("fzn_catalog_view", "owner") },
		{ FZN_FILE_CATALOG_DIFF_NAMES, QT_TRANSLATE_NOOP("fzn_catalog_view", "owner's names") },
		{ FZN_FILE_CATALOG_DIFF_XATTRS, QT_TRANSLATE_NOOP("fzn_catalog_view", "extended attributes") },
		{ FZN_FILE_CATALOG_DIFF_FLAGS, QT_TRANSLATE_NOOP("fzn_catalog_view", "inode flags") },
		{ FZN_FILE_CATALOG_DIFF_MTIME, QT_TRANSLATE_NOOP("fzn_catalog_view", "modified") },
		{ FZN_FILE_CATALOG_DIFF_SIZE, QT_TRANSLATE_NOOP("fzn_catalog_view", "size") },
		{ FZN_FILE_CATALOG_DIFF_CONTENT, QT_TRANSLATE_NOOP("fzn_catalog_view", "bytes") },
		{ FZN_FILE_CATALOG_DIFF_LAYOUT, QT_TRANSLATE_NOOP("fzn_catalog_view", "holes") },
		{ FZN_FILE_CATALOG_DIFF_TARGET, QT_TRANSLATE_NOOP("fzn_catalog_view", "target") },
		{ FZN_FILE_CATALOG_DIFF_DEVICE, QT_TRANSLATE_NOOP("fzn_catalog_view", "device numbers") },
		{ FZN_FILE_CATALOG_DIFF_LINK, QT_TRANSLATE_NOOP("fzn_catalog_view", "hard links") },
		{ FZN_FILE_CATALOG_DIFF_MOUNT, QT_TRANSLATE_NOOP("fzn_catalog_view", "mount point") },
		{ FZN_FILE_CATALOG_DIFF_UNREAD, QT_TRANSLATE_NOOP("fzn_catalog_view", "what was not read") },
	};
	QStringList out;

	for (const auto &w : WORDS)
		if (d & w.bit)
			out << QCoreApplication::translate("fzn_catalog_view", w.word);
	return out.join(QStringLiteral(", "));
}

static QString unset_words(int what)
{
	switch (what) {
	case FZN_FILE_CATALOG_UNSET_MAKE: return fzn_catalog_view::tr("could not be made");
	case FZN_FILE_CATALOG_UNSET_CONTENT: return fzn_catalog_view::tr("its bytes were not written");
	case FZN_FILE_CATALOG_UNSET_OWNER: return fzn_catalog_view::tr("its owner was not set");
	case FZN_FILE_CATALOG_UNSET_MODE: return fzn_catalog_view::tr("its mode was not set");
	case FZN_FILE_CATALOG_UNSET_XATTR: return fzn_catalog_view::tr("an extended attribute was not set");
	case FZN_FILE_CATALOG_UNSET_FLAGS: return fzn_catalog_view::tr("its inode flags were not set");
	case FZN_FILE_CATALOG_UNSET_TIMES: return fzn_catalog_view::tr("its times were not set");
	case FZN_FILE_CATALOG_UNSET_LINK: return fzn_catalog_view::tr("it was not linked to its other name");
	case FZN_FILE_CATALOG_UNSET_UNREAD: return fzn_catalog_view::tr("the version does not have all of it");
	}
	return QStringLiteral("?");
}

/* A PATH AS A PERSON READS IT: the root by a word, the rest from it. */
static QString path_words(const fzn_file_catalog_entry_t *e)
{
	return e->path_len ? QString::fromUtf8(e->path, (int)e->path_len) : fzn_catalog_view::tr("(the top folder)");
}

static QString when_words(int64_t s)
{
	return QLocale().toString(QDateTime::fromSecsSinceEpoch(s), QLocale::ShortFormat);
}

/* HOW LONG A WATCHER HAS STOOD SO, roughly: a person wants "3 days", not ms. */
static QString since_words(uint64_t ms)
{
	const uint64_t s = ms / 1000u;

	if (s < 120u)
		return fzn_catalog_view::tr("%n second(s)", nullptr, (int)s);
	if (s < 7200u)
		return fzn_catalog_view::tr("%n minute(s)", nullptr, (int)(s / 60u));
	if (s < 2u * 86400u)
		return fzn_catalog_view::tr("%n hour(s)", nullptr, (int)(s / 3600u));
	return fzn_catalog_view::tr("%n day(s)", nullptr, (int)(s / 86400u));
}

/* WHERE `fuzznet catalog-scan` KEEPS ITS STORE when none is named, as the
 * command line finds it: made by nobody here. */
static QString default_store()
{
	const QByteArray data = qgetenv("XDG_DATA_HOME"), home = qgetenv("HOME");

	if (data.startsWith('/'))
		return QString::fromLocal8Bit(data) + QStringLiteral("/fuzznet/catalog");
	if (home.startsWith('/'))
		return QString::fromLocal8Bit(home) + QStringLiteral("/.local/share/fuzznet/catalog");
	return QString();
}

static QString hex_of(const uint8_t key[32])
{
	return QString::fromLatin1(QByteArray((const char *)key, 32).toHex());
}

static QTableWidget *table(int columns, const QString &name, QWidget *parent)
{
	auto *t = new QTableWidget(0, columns, parent);

	t->horizontalHeader()->setStretchLastSection(true);
	t->verticalHeader()->hide();
	fzn_compact_rows(t);
	t->setSelectionBehavior(QAbstractItemView::SelectRows);
	t->setEditTriggers(QAbstractItemView::NoEditTriggers);
	t->setAccessibleName(name);
	return t;
}

/* ------------------------------------------------------------- the view */

fzn_catalog_view::fzn_catalog_view(fzn_notebook_view_ask_t ask, void *ask_ctx, QWidget *parent)
    : QWidget(parent), m_rpc(new fzn_gui_rpc), m_on(new fzn_gui_catalog)
{
	fzn_phone_layout_watch(this);
	fzn_gui_rpc_init(m_rpc, ask, ask_ctx);
	fzn_hash_monocypher_init(&m_on->hash);
	fzn_aead_monocypher_init(&m_on->aead);
	fzn_random_system_init(&m_on->rng);
	memset(&m_on->store, 0, sizeof m_on->store);
	memset(&m_on->progress, 0, sizeof m_on->progress);
	memset(&m_on->result, 0, sizeof m_on->result);
	m_on->read = new fzn_long_work(this);
	m_on->restore = new fzn_long_work(this);

	auto *title = fzn_plain_label(tr("Versions of your files"), this);
	QFont bold = title->font();
	bold.setBold(true);
	title->setFont(bold);
	auto *note = fzn_plain_label(tr("Each version holds every file of a folder with all it was: its bytes, owner, permissions, "
	                                "attributes and times. Any version can be made again in an empty folder."),
	                             this);
	note->setWordWrap(true);
	m_store = new fzn_combo_box(this);
	m_store->setAccessibleName(tr("Where the versions are kept"));
	m_store->setSizeAdjustPolicy(QComboBox::AdjustToMinimumContentsLengthWithIcon);
	m_store->setMinimumContentsLength(16);
	m_other = new QPushButton(tr("Other..."), this);
	m_other->setAccessibleName(tr("Choose another folder of versions"));
	m_watcher = fzn_plain_label(this);
	m_watcher->setWordWrap(true);
	m_watch = new QPushButton(this);
	m_none = fzn_plain_label(this);
	m_none->setWordWrap(true);
	m_versions = table(4, tr("The versions"), this);
	m_versions->setHorizontalHeaderLabels({ tr("Version"), tr("Made"), tr("Paths"), tr("Kept") });
	for (int c = 0; c < 3; c++)
		m_versions->horizontalHeader()->setSectionResizeMode(c, QHeaderView::ResizeToContents);
	m_versions->setSelectionMode(QAbstractItemView::ExtendedSelection);
	/* ROOM FOR A FEW VERSIONS on a phone too, where the files took it all. */
	m_versions->setMinimumHeight(m_versions->horizontalHeader()->sizeHint().height()
	                             + 4 * m_versions->verticalHeader()->defaultSectionSize() + 2 * m_versions->frameWidth());
	m_paths = new QPushButton(tr("Show its files"), this);
	m_changes = new QPushButton(tr("What changed"), this);
	m_changes->setToolTip(fzn_plain_tip(tr("Between the two versions chosen, or the one chosen and the one before it.")));
	m_restore = new QPushButton(tr("Restore..."), this);
	m_restore->setAccessibleName(tr("Restore the version chosen into an empty folder"));
	m_progress = new QProgressBar(this);
	m_progress->setAccessibleName(tr("How far it is"));
	m_progress->setTextVisible(false);
	m_progress->setMaximumHeight(m_progress->fontMetrics().height() / 2 + 2);
	m_progress->hide();
	m_stop = new QPushButton(tr("Stop"), this);
	m_stop->hide();
	m_find = new QLineEdit(this);
	m_find->setPlaceholderText(tr("Find a path"));
	m_find->setAccessibleName(tr("Show only the paths holding these words"));
	m_find->setClearButtonEnabled(true);
	m_find->hide();
	m_rows = table(3, tr("The files"), this);
	m_rows->hide();
	m_status = fzn_plain_label(this);
	m_status->setWordWrap(true);

	/* BETWEEN THIS USER'S HOSTS, behind its expander: what diskcfgd sets up
	 * once, and a person rarely. */
	m_between = new QCheckBox(tr("Between your devices"), this);
	m_hosts_box = new QWidget(this);
	auto *between = new QVBoxLayout(m_hosts_box);
	fzn_no_margins(between);
	auto *grants_note = fzn_plain_label(tr("Devices that may copy these versions from here, to keep them safe:"), m_hosts_box);
	grants_note->setWordWrap(true);
	m_grants = table(3, tr("Devices that may copy versions from here"), m_hosts_box);
	m_grants->setHorizontalHeaderLabels({ tr("Device"), tr("Folder"), tr("Kept in") });
	m_grants->horizontalHeader()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
	m_grants->setSelectionMode(QAbstractItemView::SingleSelection);
	m_grants->setSizeAdjustPolicy(QAbstractScrollArea::AdjustToContents);
	m_grants->hide();
	m_grants_none = fzn_plain_label(tr("No device may copy them yet."), m_hosts_box);
	m_revoke = new QPushButton(tr("Take back"), m_hosts_box);
	m_revoke->setEnabled(false);
	m_revoke->hide();
	m_grant_host = new fzn_combo_box(m_hosts_box);
	m_grant_host->setAccessibleName(tr("The device that may copy them"));
	m_grant_host->setSizeAdjustPolicy(QComboBox::AdjustToMinimumContentsLengthWithIcon);
	m_grant_host->setMinimumContentsLength(10);
	m_grant_root = new QLineEdit(m_hosts_box);
	m_grant_root->setPlaceholderText(tr("the folder, or one in it"));
	m_grant_root->setAccessibleName(tr("The folder whose versions it may copy"));
	m_grant = new QPushButton(tr("Let it copy"), m_hosts_box);
	auto *pull_note = fzn_plain_label(tr("Or copy a device's versions here, with every file they hold:"), m_hosts_box);
	pull_note->setWordWrap(true);
	m_pull_host = new fzn_combo_box(m_hosts_box);
	m_pull_host->setAccessibleName(tr("The device to copy versions from"));
	m_pull_host->setSizeAdjustPolicy(QComboBox::AdjustToMinimumContentsLengthWithIcon);
	m_pull_host->setMinimumContentsLength(10);
	m_pull_root = new QLineEdit(m_hosts_box);
	m_pull_root->setPlaceholderText(tr("its folder, as it names it"));
	m_pull_root->setAccessibleName(tr("The folder on that device"));
	m_pull = new QPushButton(tr("Copy into..."), m_hosts_box);
	m_pull->setAccessibleName(tr("Copy its newest version into a folder here"));
	m_pull_status = fzn_plain_label(m_hosts_box);
	m_pull_status->setWordWrap(true);
	m_pull_timer = new QTimer(this);
	m_pull_timer->setInterval(PULL_TICK_MS);

	auto *grant_row = new QBoxLayout(QBoxLayout::LeftToRight);
	grant_row->addWidget(m_grant_host);
	grant_row->addWidget(m_grant_root, 1);
	grant_row->addWidget(m_grant, 0, Qt::AlignLeft);
	auto *pull_row = new QBoxLayout(QBoxLayout::LeftToRight);
	pull_row->addWidget(m_pull_host);
	pull_row->addWidget(m_pull_root, 1);
	pull_row->addWidget(m_pull, 0, Qt::AlignLeft);
	between->addWidget(grants_note);
	between->addWidget(m_grants);
	between->addWidget(m_grants_none);
	between->addWidget(m_revoke, 0, Qt::AlignLeft);
	between->addLayout(grant_row);
	between->addWidget(pull_note);
	between->addLayout(pull_row);
	between->addWidget(m_pull_status);
	m_hosts_box->hide();

	auto *store_row = new QHBoxLayout;
	store_row->addWidget(m_store, 1);
	store_row->addWidget(m_other);
	auto *watch_row = new QHBoxLayout;
	watch_row->addWidget(m_watcher, 1);
	watch_row->addWidget(m_watch, 0, Qt::AlignTop);
	m_acts = new QBoxLayout(QBoxLayout::LeftToRight);
	m_acts->addWidget(m_paths, 0, Qt::AlignLeft);
	m_acts->addWidget(m_changes, 0, Qt::AlignLeft);
	m_acts->addWidget(m_restore, 0, Qt::AlignLeft);
	m_acts->addStretch(1);
	auto *progress_row = new QHBoxLayout;
	progress_row->addWidget(m_progress, 1);
	progress_row->addWidget(m_stop);
	auto *col = new QVBoxLayout(this);
	fzn_no_margins(col);
	col->addWidget(title);
	col->addWidget(note);
	col->addLayout(store_row);
	col->addLayout(watch_row);
	col->addWidget(m_none);
	col->addWidget(m_versions, 1);
	col->addLayout(m_acts);
	col->addLayout(progress_row);
	col->addWidget(m_find);
	col->addWidget(m_rows, 2);
	col->addWidget(m_status);
	col->addWidget(m_between);
	col->addWidget(m_hosts_box);

	connect(m_store, QOverload<int>::of(&QComboBox::activated), [this](int) {
		log(tr("The store %1 chosen.").arg(store()));
		list_versions();
	});
	connect(m_other, &QPushButton::clicked, [this]() {
		const QString dir = QFileDialog::getExistingDirectory(this, tr("A folder of versions"), store());
		if (!dir.isEmpty())
			set_store(dir);
	});
	connect(m_watch, &QPushButton::clicked, [this]() { (void)watch(); });
	connect(m_versions, &QTableWidget::itemSelectionChanged, [this]() { shown_acts(); });
	qtkit_choose_by_screen_reader(m_versions, nullptr);
	connect(m_paths, &QPushButton::clicked, [this]() { (void)show_paths(); });
	connect(m_changes, &QPushButton::clicked, [this]() { (void)show_changes(); });
	connect(m_restore, &QPushButton::clicked, [this]() {
		const QString dir = QFileDialog::getExistingDirectory(this, tr("Restore into an empty folder"));
		if (!dir.isEmpty())
			(void)restore_to(dir);
	});
	connect(m_stop, &QPushButton::clicked, [this]() { stop(); });
	connect(m_find, &QLineEdit::textChanged, [this](const QString &t) { set_find(t); });
	connect(m_between, &QCheckBox::toggled, [this](bool on) {
		m_hosts_box->setVisible(on);
		if (on)
			read_node();
	});
	connect(m_grants, &QTableWidget::itemSelectionChanged,
	        [this]() { m_revoke->setEnabled(!m_grants->selectionModel()->selectedRows().isEmpty()); });
	connect(m_revoke, &QPushButton::clicked, [this]() {
		const auto rows = m_grants->selectionModel()->selectedRows();
		if (!rows.isEmpty())
			(void)take_back(rows.first().row());
	});
	connect(m_grant, &QPushButton::clicked, [this]() { (void)grant(m_grant_host->currentIndex(), m_grant_root->text()); });
	connect(m_pull, &QPushButton::clicked, [this]() {
		const QString into = QFileDialog::getExistingDirectory(this, tr("Copy the versions into"));
		if (!into.isEmpty())
			(void)pull(m_pull_host->currentIndex(), m_pull_root->text(), into);
	});
	connect(m_pull_timer, &QTimer::timeout, [this]() { tick(); });
	/* AN ACT's ANSWER UNDER THE ACT, sec 1731. */
	fzn_answer_near(this, m_status);
	shown_acts();
}

fzn_catalog_view::~fzn_catalog_view()
{
	/* A RESTORE UNDER WAY IS STOPPED, and waited for: it stops at its next
	 * path or MiB, and its thread holds this view's state. */
	m_on->stop_asked = true;
	if (m_on->worker.joinable())
		m_on->worker.join();
	if (m_on->a_open)
		fzn_file_catalog_reader_close(&m_on->a);
	if (m_on->b_open)
		fzn_file_catalog_reader_close(&m_on->b);
	if (m_on->open)
		fzn_file_catalog_store_close(&m_on->store);
	delete m_on;
	delete m_rpc;
}

void fzn_catalog_view::answer_binary(int (*answer)(void *ctx, const uint8_t *msg, size_t len, uint8_t *reply,
                                                   size_t reply_cap, size_t *reply_len),
                                     void *ctx)
{
	m_rpc->c.binary_answer = answer;
	m_rpc->c.binary_ctx = ctx;
}

void fzn_catalog_view::on_log(std::function<void(const QString &line)> log) { m_log = std::move(log); }

void fzn_catalog_view::log(const QString &line)
{
	if (m_log && !line.isEmpty())
		m_log(line);
}

void fzn_catalog_view::say(const QString &line)
{
	m_status->setText(line);
	log(line);
}

bool fzn_catalog_view::busy() const { return m_on->reading || m_on->restoring; }

bool fzn_catalog_view::restoring() const { return m_on->restoring; }

QString fzn_catalog_view::status() const { return m_status->text(); }

QString fzn_catalog_view::store() const { return m_store->currentData().toString(); }

QStringList fzn_catalog_view::stores() const
{
	QStringList out;

	for (int i = 0; i < m_store->count(); i++)
		out << m_store->itemData(i).toString();
	return out;
}

/* ------------------------------------------------------------ the node */

static void watch_kept(void *ctx, const fzn_rpc_catalog_watch_t *w)
{
	static_cast<fzn_gui_catalog *>(ctx)->watches.push_back(*w);
}

static void grant_kept(void *ctx, const fzn_rpc_catalog_grant_t *g)
{
	static_cast<fzn_gui_catalog *>(ctx)->grants.push_back(*g);
}

/* THE WATCHERS, the grants and this user's other hosts: what the node says.
 * A node that keeps no catalogs, or one too old, says nothing of them, and
 * the store is read all the same. */
void fzn_catalog_view::read_node()
{
	fzn_gui_siblings siblings;

	m_on->watches.clear();
	if (fzn_rpc_catalog_watches_each(&m_rpc->c, watch_kept, m_on) != FZN_RPC_OK) {
		log(tr("The node did not list its watchers: %1").arg(QString::fromUtf8(fzn_gui_rpc_silent(m_rpc))));
		m_on->watches.clear();
	}
	if (!m_between->isChecked())
		return;
	m_on->grants.clear();
	if (fzn_rpc_catalog_grants_each(&m_rpc->c, grant_kept, m_on) != FZN_RPC_OK) {
		log(tr("The node did not list its grants: %1").arg(QString::fromUtf8(fzn_gui_rpc_silent(m_rpc))));
		m_on->grants.clear();
	}
	m_on->hosts.clear();
	if (fzn_gui_sibling_list(&m_rpc->c, &siblings) == FZN_RPC_OK)
		for (size_t i = 0; i < siblings.count; i++) {
			fzn_gui_catalog::host h;
			const auto &e = siblings.entries[i];

			memcpy(h.key, e.host_pubkey, 32);
			h.name = e.name_len ? QString::fromUtf8(e.name, (int)e.name_len) : hex_of(e.host_pubkey).left(8);
			m_on->hosts.append(h);
		}
	for (QComboBox *c : { m_grant_host, m_pull_host }) {
		const QSignalBlocker quiet(c);
		const int was = c->currentIndex();

		c->clear();
		for (const auto &h : std::as_const(m_on->hosts))
			c->addItem(h.name);
		c->setCurrentIndex(was >= 0 && was < c->count() ? was : 0);
	}
	fill_grants();
}

void fzn_catalog_view::fill_grants()
{
	m_grants->setRowCount((int)m_on->grants.size());
	for (int i = 0; i < (int)m_on->grants.size(); i++) {
		const auto &g = m_on->grants[(size_t)i];
		const QString key = hex_of(g.host);
		QString name = key.left(8);

		for (const auto &h : std::as_const(m_on->hosts))
			if (!memcmp(h.key, g.host, 32))
				name = h.name;
		m_grants->setItem(i, 0, new QTableWidgetItem(name));
		m_grants->setItem(i, 1, new QTableWidgetItem(QString::fromUtf8(g.root)));
		m_grants->setItem(i, 2, new QTableWidgetItem(QString::fromUtf8(g.store)));
	}
	m_revoke->setEnabled(!m_grants->selectionModel()->selectedRows().isEmpty());
	/* NONE GIVEN, NO EMPTY TABLE: a line says so. */
	m_grants->setVisible(!m_on->grants.empty());
	m_revoke->setVisible(!m_on->grants.empty());
	m_grants_none->setVisible(m_on->grants.empty());
}

/* THE WATCHER'S LINE, sec 2083: whether the node keeps a journal of the
 * chosen store's tree, so that a scan reads only what moved. */
void fzn_catalog_view::watcher_line()
{
	const QByteArray dir = store().toUtf8();
	const fzn_rpc_catalog_watch_t *w = nullptr;

	for (const auto &one : m_on->watches)
		if (dir == one.store)
			w = &one;
	m_watch->setVisible(!dir.isEmpty() && (w || !m_on->root.isEmpty()));
	m_watch->setText(w ? tr("Stop watching") : tr("Watch it"));
	if (!w) {
		m_watcher->setText(m_on->root.isEmpty()
		                           ? tr("Not watched.")
		                           : tr("Not watched: each new version reads all of %1 again.").arg(m_on->root));
		return;
	}
	const QString root = QString::fromUtf8(w->root), since = since_words(w->since_ms);
	QString line;

	switch (w->state) {
	case FZN_RPC_CATALOG_WATCH_STARTING:
		line = tr("Beginning to watch %1: %n folder(s) so far.", nullptr, (int)w->watched).arg(root);
		break;
	case FZN_RPC_CATALOG_WATCH_WATCHING:
		line = w->fanotify == 1 ? tr("Watched for %1: a new version reads only what changed in %2.").arg(since, root)
		                        : tr("Watched for %1, %n folder(s): a new version reads only what changed in %2.", nullptr,
		                             (int)w->watched)
		                                  .arg(since, root);
		if (w->unwatched)
			line += QLatin1Char(' ')
			        + tr("%n folder(s) could not be watched, so each version reads all of it again.", nullptr,
			             (int)w->unwatched);
		break;
	case FZN_RPC_CATALOG_WATCH_WAITING:
		line = tr("Not watched for %1, and tried again soon: %2").arg(since, QString::fromUtf8(w->why));
		break;
	case FZN_RPC_CATALOG_WATCH_STOPPING:
		line = tr("Its watcher is stopping.");
		break;
	}
	m_watcher->setText(line);
}

QString fzn_catalog_view::watcher() const { return m_watcher->text(); }

QString fzn_catalog_view::watch_text() const { return m_watch->isHidden() ? QString() : m_watch->text(); }

/* BEGUN OR ENDED by the host setting the node follows, `catalog/watch/NAME`
 * = `STORE ROOT` (sec 2083), named for the tree's last folder. */
bool fzn_catalog_view::watch()
{
	const QByteArray dir = store().toUtf8();

	for (const auto &w : m_on->watches)
		if (dir == w.store) {
			const QByteArray key = QByteArray("catalog.watch.") + w.name;

			if (fzn_rpc_config_clear(&m_rpc->c, key.constData(), (size_t)key.size()) != FZN_RPC_OK) {
				say(tr("Still watched: %1").arg(QString::fromUtf8(fzn_gui_rpc_silent(m_rpc))));
				return false;
			}
			say(tr("No longer watched. Each new version reads all of %1 again.").arg(QString::fromUtf8(w.root)));
			(void)refresh();
			return true;
		}
	if (m_on->root.isEmpty()) {
		say(tr("This folder holds no version yet, so there is nothing to watch."));
		return false;
	}
	if (dir.contains(' ')) {
		say(tr("Not watched: the node is told where the versions are by a path with no space in it."));
		return false;
	}
	/* ITS NAME, a word of the tree's last folder; another taken, numbered. */
	QByteArray name;
	for (const char ch : QDir(m_on->root).dirName().toLatin1().toLower())
		if ((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '-' || ch == '_')
			name += ch;
	name = name.left(32);
	if (name.isEmpty())
		name = "tree";
	const QByteArray stem = name;
	for (int n = 2;; n++) {
		bool taken = false;

		for (const auto &w : m_on->watches)
			taken = taken || name == w.name;
		if (!taken)
			break;
		name = stem + QByteArray::number(n);
	}
	const QByteArray key = QByteArray("catalog.watch.") + name, value = dir + ' ' + m_on->root.toUtf8();
	if (fzn_rpc_config_set(&m_rpc->c, key.constData(), (size_t)key.size(), value.constData(), (size_t)value.size(), nullptr, 0,
	                       nullptr)
	    != FZN_RPC_OK) {
		say(tr("Not watched: %1").arg(QString::fromUtf8(fzn_gui_rpc_silent(m_rpc))));
		return false;
	}
	say(tr("Watched from now on: a new version reads only what changed in %1.").arg(m_on->root));
	(void)refresh();
	return true;
}

/* ------------------------------------------------------------ the store */

bool fzn_catalog_view::refresh()
{
	bool answered;

	read_node();
	answered = m_rpc->c.answered;
	{
		/* THE STORES THIS VIEW KNOWS: the command line's, the node's
		 * watchers' and grants', and those named here. */
		QStringList all;
		const QString was = store(), first = default_store();

		if (!first.isEmpty())
			all << first;
		for (const auto &w : m_on->watches)
			all << QString::fromUtf8(w.store);
		for (const auto &g : m_on->grants)
			all << QString::fromUtf8(g.store);
		all << m_on->extra;
		all.removeDuplicates();
		const QSignalBlocker quiet(m_store);
		m_store->clear();
		for (const QString &d : std::as_const(all))
			m_store->addItem(d == first ? tr("%1 (the usual place)").arg(d) : d, d);
		const int at = m_store->findData(was);
		m_store->setCurrentIndex(at >= 0 ? at : 0);
	}
	list_versions();
	return answered;
}

void fzn_catalog_view::set_store(const QString &dir)
{
	const QString d = QDir::cleanPath(dir);

	if (!m_on->extra.contains(d))
		m_on->extra << d;
	if (m_store->findData(d) < 0)
		m_store->addItem(d, d);
	m_store->setCurrentIndex(m_store->findData(d));
	log(tr("The store %1 chosen.").arg(d));
	list_versions();
}

/* THE STORE CHOSEN, opened, and its versions read in steps: the newest
 * first, each counted once. */
void fzn_catalog_view::list_versions()
{
	const QString dir = store();
	fzn_file_catalog_err_t err;

	m_on->read->cancel();
	if (m_on->a_open)
		fzn_file_catalog_reader_close(&m_on->a);
	if (m_on->b_open)
		fzn_file_catalog_reader_close(&m_on->b);
	m_on->a_open = m_on->b_open = false;
	if (m_on->open)
		fzn_file_catalog_store_close(&m_on->store);
	m_on->open = false;
	m_on->all.clear();
	m_on->root.clear();
	m_on->dir = dir;
	m_versions->setRowCount(0);
	m_none->hide();
	if (m_on->mode != fzn_gui_catalog::UNSET) {
		m_rows->hide();
		m_find->hide();
	}
	memset(&m_on->store, 0, sizeof m_on->store);
	if (dir.isEmpty()) {
		m_none->setText(tr("There is no folder of versions here: neither XDG_DATA_HOME nor HOME is set."));
		m_none->show();
	} else if ((err = fzn_file_catalog_store_open(&m_on->store, dir.toUtf8().constData(), 0, &m_on->hash, &m_on->aead,
	                                              &m_on->rng))
	           != FZN_FILE_CATALOG_OK) {
		m_none->setText(err == FZN_FILE_CATALOG_ERR_ABSENT
		                        ? tr("No versions are kept in %1 yet. `fuzznet catalog-scan` makes the first, and diskcfgd's "
		                             "backups make them every night.")
		                                  .arg(dir)
		                : err == FZN_FILE_CATALOG_ERR_EXPOSED
		                        ? tr("%1 is not read: others could read or change it, and the versions say as much as the "
		                             "files do. It must be a folder of yours alone.")
		                                  .arg(dir)
		                        : tr("%1 could not be opened: %2").arg(dir, QString::fromLocal8Bit(strerror(errno))));
		m_none->show();
		log(m_none->text());
	} else {
		m_on->open = true;
		m_on->next = m_on->store.latest;
		if (!m_on->store.latest) {
			m_none->setText(tr("No versions are kept in %1 yet.").arg(dir));
			m_none->show();
		} else {
			fzn_file_catalog_reader_t r;

			if (fzn_file_catalog_reader_open(&m_on->store, m_on->store.latest, &r) == FZN_FILE_CATALOG_OK) {
				m_on->root = QString::fromUtf8(r.root);
				fzn_file_catalog_reader_close(&r);
			}
			m_on->mode = m_on->mode == fzn_gui_catalog::UNSET ? fzn_gui_catalog::UNSET : fzn_gui_catalog::NONE;
			m_on->counting = false;
			m_on->done = 0;
			m_on->of = m_on->store.latest;
			m_progress->setRange(0, (int)qMin<uint64_t>(m_on->of, INT32_MAX));
			m_progress->setValue(0);
			m_on->reading = true;
			m_on->read->start([this]() { return step_versions(); },
			                  [this]() {
				                  m_on->reading = false;
				                  if (m_on->a_open)
					                  fzn_file_catalog_reader_close(&m_on->a);
				                  m_on->a_open = false;
				                  log(tr("Reading the versions stopped."));
			                  });
		}
	}
	watcher_line();
	shown_acts();
}

static void version_row(QTableWidget *t, int row, const fzn_gui_catalog::version &v)
{
	QString paths, kept;

	if (v.damaged) {
		paths = fzn_catalog_view::tr("damaged: %1").arg(v.why);
	} else {
		paths = QLocale().toString((qulonglong)v.paths);
		if (v.unread)
			paths = fzn_catalog_view::tr("%1, %n not read", nullptr, (int)v.unread).arg(paths);
		kept = v.base ? fzn_catalog_view::tr("changes since %1, %2").arg(v.base).arg(fzn_size_words(v.own))
		              : fzn_catalog_view::tr("whole, %1").arg(fzn_size_words(v.own));
	}
	t->setItem(row, 0, new QTableWidgetItem(QString::number(v.number)));
	t->setItem(row, 1, new QTableWidgetItem(v.made_us ? when_words((int64_t)(v.made_us / 1000000u)) : QString()));
	t->setItem(row, 2, new QTableWidgetItem(paths));
	t->setItem(row, 3, new QTableWidgetItem(kept));
}

/* ONE STEP OF THE LIST: a version opened, or up to STEP_ITEMS of its paths
 * counted, or its row put in. A version read once is taken as it was. */
int fzn_catalog_view::step_versions()
{
	auto *on = m_on;
	const QString key = on->dir + QLatin1Char('\n') + QString::number(on->next);

	if (!on->next) {
		on->reading = false;
		m_progress->hide();
		m_stop->setVisible(restoring());
		shown_acts();
		log(tr("%n version(s) of %1 listed.", nullptr, (int)on->all.size()).arg(on->dir));
		return FZN_WORK_DONE;
	}
	m_progress->show();
	m_stop->show();
	if (!on->counting && on->known.contains(key)) {
		on->all.append(on->known.value(key));
	} else {
		if (!on->counting) {
			fzn_gui_catalog::version v;
			const fzn_file_catalog_err_t err = fzn_file_catalog_reader_open(&on->store, on->next, &on->a);

			if (err != FZN_FILE_CATALOG_OK) {
				v.number = on->next;
				v.damaged = true;
				v.why = QString::fromUtf8(fzn_file_catalog_err_str(err));
				on->all.append(v);
				log(tr("The version %1 of %2 could not be read: %3").arg(on->next).arg(on->dir, v.why));
				goto next;
			}
			on->a_open = true;
			on->counting = true;
			on->ra = 0;
			on->na = 0; /* paths */
			on->nb = 0; /* not read */
			return FZN_WORK_MORE;
		}
		for (unsigned i = 0; i < STEP_ITEMS && (on->ra = fzn_file_catalog_reader_next(&on->a, &on->ea)) == 1; i++)
			on->ea->step ? on->nb++ : on->na++;
		if (on->ra == 1)
			return FZN_WORK_MORE;
		{
			fzn_gui_catalog::version v;

			v.number = on->next;
			v.made_us = on->a.made_us;
			v.paths = on->na;
			v.unread = on->nb;
			v.base = on->a.base_number;
			if (on->ra < 0) {
				v.damaged = true;
				v.why = QString::fromUtf8(fzn_file_catalog_err_str((fzn_file_catalog_err_t)on->ra));
				log(tr("The version %1 of %2 is damaged: %3").arg(on->next).arg(on->dir, v.why));
			} else {
				(void)fzn_file_catalog_version_size(&on->store, on->next, &v.own, nullptr, nullptr);
				on->known.insert(key, v);
			}
			fzn_file_catalog_reader_close(&on->a);
			on->a_open = false;
			on->counting = false;
			on->all.append(v);
		}
	}
next:
	m_versions->setRowCount((int)on->all.size());
	version_row(m_versions, (int)on->all.size() - 1, on->all.last());
	if (on->all.size() == 1)
		m_versions->selectRow(0);
	on->next--;
	m_progress->setValue((int)qMin<uint64_t>(++on->done, INT32_MAX));
	return FZN_WORK_MORE;
}

QStringList fzn_catalog_view::versions() const
{
	QStringList out;

	for (int r = 0; r < m_versions->rowCount(); r++) {
		QStringList cells;

		for (int c = 0; c < m_versions->columnCount(); c++)
			cells << (m_versions->item(r, c) ? m_versions->item(r, c)->text() : QString());
		out << cells.join(QStringLiteral(" | "));
	}
	return out;
}

void fzn_catalog_view::choose(int row)
{
	m_versions->clearSelection();
	m_versions->selectRow(row);
}

void fzn_catalog_view::choose_two(int row, int other)
{
	m_versions->clearSelection();
	m_versions->selectionModel()->select(m_versions->model()->index(row, 0),
	                                     QItemSelectionModel::Select | QItemSelectionModel::Rows);
	m_versions->selectionModel()->select(m_versions->model()->index(other, 0),
	                                     QItemSelectionModel::Select | QItemSelectionModel::Rows);
}

/* THE VERSIONS CHOSEN, by number, oldest first. */
static QList<uint64_t> chosen_numbers(const QTableWidget *t, const QList<fzn_gui_catalog::version> &all)
{
	QList<uint64_t> out;

	for (const QModelIndex &i : t->selectionModel()->selectedRows())
		if (i.row() < all.size() && !all[i.row()].damaged)
			out << all[i.row()].number;
	std::sort(out.begin(), out.end());
	return out;
}

/* THE BUTTONS THAT MEAN SOMETHING NOW. */
void fzn_catalog_view::shown_acts()
{
	const QList<uint64_t> n = chosen_numbers(m_versions, m_on->all);
	const bool reading = m_on->reading;

	m_paths->setEnabled(!reading && n.size() == 1);
	m_changes->setEnabled(!reading && (n.size() == 2 || (n.size() == 1 && n[0] > 1)));
	m_restore->setEnabled(n.size() == 1 && !restoring());
	m_store->setEnabled(!restoring());
	m_other->setEnabled(!restoring());
}

/* ------------------------------------------------------- what is shown */

static void put_row(QTableWidget *t, const QStringList &cells, const QString &find)
{
	const int row = t->rowCount();

	t->insertRow(row);
	for (int c = 0; c < cells.size(); c++)
		t->setItem(row, c, new QTableWidgetItem(cells[c]));
	if (!find.isEmpty())
		t->setRowHidden(row, !cells[0].contains(find, Qt::CaseInsensitive));
}

static void rows_for(QTableWidget *t, QLineEdit *find, const QStringList &heads, const QString &name)
{
	t->setRowCount(0);
	t->setColumnCount(heads.size());
	t->setHorizontalHeaderLabels(heads);
	for (int c = 1; c < heads.size() - 1; c++)
		t->horizontalHeader()->setSectionResizeMode(c, QHeaderView::ResizeToContents);
	t->horizontalHeader()->setSectionResizeMode(0, QHeaderView::Interactive);
	t->setColumnWidth(0, t->fontMetrics().averageCharWidth()
	                             * (fzn_phone_layout(t->parentWidget() ? t->parentWidget()->width() : 900) ? 16 : 32));
	for (int c = 0; c < heads.size(); c++)
		t->setColumnHidden(c, false);
	t->setAccessibleName(name);
	t->show();
	find->show();
}

bool fzn_catalog_view::show_paths()
{
	const QList<uint64_t> n = chosen_numbers(m_versions, m_on->all);
	fzn_file_catalog_err_t err;

	if (!m_on->open || n.size() != 1 || m_on->reading)
		return false;
	if ((err = fzn_file_catalog_reader_open(&m_on->store, n[0], &m_on->a)) != FZN_FILE_CATALOG_OK) {
		say(tr("The version %1 could not be read: %2").arg(n[0]).arg(QString::fromUtf8(fzn_file_catalog_err_str(err))));
		return false;
	}
	m_on->a_open = true;
	m_on->mode = fzn_gui_catalog::PATHS;
	m_on->na = n[0];
	m_on->done = m_on->found = 0;
	m_on->of = 0;
	for (const auto &v : std::as_const(m_on->all))
		if (v.number == n[0])
			m_on->of = v.paths + v.unread;
	rows_for(m_rows, m_find, { tr("Path"), tr("Type"), tr("Size"), tr("Modified") },
	         tr("The files of version %1").arg(n[0]));
	m_rows->setColumnHidden(3, fzn_phone_layout(width()));
	m_progress->setRange(0, (int)qMin<uint64_t>(m_on->of, INT32_MAX));
	m_progress->setValue(0);
	m_status->setText(tr("Reading the files of version %1...").arg(n[0]));
	log(m_status->text());
	m_on->reading = true;
	m_on->read->start([this]() { return step_paths(); },
	                  [this]() {
		                  m_on->reading = false;
		                  fzn_file_catalog_reader_close(&m_on->a);
		                  m_on->a_open = false;
		                  say(tr("Stopped: %n path(s) of version %1 shown.", nullptr, (int)m_on->done).arg(m_on->na));
	                  });
	shown_acts();
	return true;
}

int fzn_catalog_view::step_paths()
{
	auto *on = m_on;
	const QString find = m_find->text();
	unsigned i = 0;

	m_progress->show();
	m_stop->show();
	for (; i < STEP_ITEMS && (on->ra = fzn_file_catalog_reader_next(&on->a, &on->ea)) == 1; i++) {
		const fzn_file_catalog_entry_t *e = on->ea;

		on->done++;
		if (e->step) {
			put_row(m_rows, { path_words(e), step_words(e->step), QString(), QString() }, find);
			continue;
		}
		put_row(m_rows,
		        { path_words(e), type_words(e->type) + (e->mount ? tr(", mounted") : QString()),
		          e->type == FZN_FILE_CATALOG_REGULAR ? fzn_size_words(e->size)
		          : e->type == FZN_FILE_CATALOG_SYMLINK ? QString::fromUtf8(e->target, (int)e->target_len)
		                                                : QString(),
		          when_words(e->mtime.s) },
		        find);
	}
	m_progress->setValue((int)qMin<uint64_t>(on->done, INT32_MAX));
	if (on->ra == 1)
		return FZN_WORK_MORE;
	fzn_file_catalog_reader_close(&on->a);
	on->a_open = false;
	on->reading = false;
	m_progress->hide();
	m_stop->setVisible(restoring());
	if (on->ra < 0)
		say(tr("Version %1 could not be read to its end: %2")
		            .arg(on->na)
		            .arg(QString::fromUtf8(fzn_file_catalog_err_str((fzn_file_catalog_err_t)on->ra))));
	else
		say(tr("Version %1 holds %n path(s).", nullptr, (int)on->done).arg(on->na));
	shown_acts();
	return FZN_WORK_DONE;
}

static int item_cmp(const fzn_file_catalog_entry_t *a, const fzn_file_catalog_entry_t *b)
{
	const int c = fzn_file_catalog_path_cmp(a->path, a->path_len, b->path, b->path_len);

	return c ? c : a->step - b->step;
}

bool fzn_catalog_view::show_changes()
{
	const QList<uint64_t> n = chosen_numbers(m_versions, m_on->all);
	fzn_file_catalog_err_t err;
	uint64_t from, to;

	if (!m_on->open || m_on->reading || n.isEmpty() || n.size() > 2 || (n.size() == 1 && n[0] < 2))
		return false;
	from = n.size() == 2 ? n[0] : n[0] - 1u;
	to = n.size() == 2 ? n[1] : n[0];
	if ((err = fzn_file_catalog_reader_open(&m_on->store, from, &m_on->a)) != FZN_FILE_CATALOG_OK
	    || ((m_on->a_open = true), (err = fzn_file_catalog_reader_open(&m_on->store, to, &m_on->b)) != FZN_FILE_CATALOG_OK)) {
		if (m_on->a_open)
			fzn_file_catalog_reader_close(&m_on->a);
		m_on->a_open = false;
		say(tr("Versions %1 and %2 could not be read: %3").arg(from).arg(to).arg(QString::fromUtf8(fzn_file_catalog_err_str(err))));
		return false;
	}
	m_on->b_open = true;
	m_on->mode = fzn_gui_catalog::CHANGES;
	m_on->na = from;
	m_on->nb = to;
	m_on->done = m_on->found = 0;
	m_on->of = 0;
	for (const auto &v : std::as_const(m_on->all))
		if (v.number == to)
			m_on->of = v.paths + v.unread;
	m_on->ra = fzn_file_catalog_reader_next(&m_on->a, &m_on->ea);
	m_on->rb = fzn_file_catalog_reader_next(&m_on->b, &m_on->eb);
	rows_for(m_rows, m_find, { tr("Path"), tr("Change"), tr("What") },
	         tr("What changed from version %1 to %2").arg(from).arg(to));
	m_progress->setRange(0, (int)qMin<uint64_t>(m_on->of, INT32_MAX));
	m_progress->setValue(0);
	m_status->setText(tr("Comparing version %1 with %2...").arg(from).arg(to));
	log(m_status->text());
	m_on->reading = true;
	m_on->read->start([this]() { return step_changes(); },
	                  [this]() {
		                  m_on->reading = false;
		                  fzn_file_catalog_reader_close(&m_on->a);
		                  fzn_file_catalog_reader_close(&m_on->b);
		                  m_on->a_open = m_on->b_open = false;
		                  say(tr("Stopped comparing: %n change(s) found so far.", nullptr, (int)m_on->found));
	                  });
	shown_acts();
	return true;
}

/* ONE STEP OF A COMPARISON: the two versions merged as the sorted lists
 * they are, as `catalog-diff` does, up to STEP_ITEMS paths at a time. */
int fzn_catalog_view::step_changes()
{
	auto *on = m_on;
	const QString find = m_find->text();

	m_progress->show();
	m_stop->show();
	for (unsigned i = 0; i < STEP_ITEMS && (on->ra == 1 || on->rb == 1); i++) {
		const int c = on->ra != 1 ? 1 : on->rb != 1 ? -1 : item_cmp(on->ea, on->eb);

		if (c < 0) {
			put_row(m_rows, { path_words(on->ea), tr("gone"), on->ea->step ? step_words(on->ea->step) : QString() }, find);
			on->found++;
			on->ra = fzn_file_catalog_reader_next(&on->a, &on->ea);
		} else if (c > 0) {
			put_row(m_rows, { path_words(on->eb), tr("added"), on->eb->step ? step_words(on->eb->step) : QString() }, find);
			on->found++;
			on->done++;
			on->rb = fzn_file_catalog_reader_next(&on->b, &on->eb);
		} else {
			const uint32_t d = fzn_file_catalog_differs(on->ea, on->eb) & FZN_FILE_CATALOG_DIFF_STATE;

			if (d) {
				put_row(m_rows, { path_words(on->ea), tr("changed"), diff_words(d) }, find);
				on->found++;
			}
			on->done++;
			on->ra = fzn_file_catalog_reader_next(&on->a, &on->ea);
			on->rb = fzn_file_catalog_reader_next(&on->b, &on->eb);
		}
	}
	m_progress->setValue((int)qMin<uint64_t>(on->done, INT32_MAX));
	if (on->ra == 1 || on->rb == 1)
		return FZN_WORK_MORE;
	fzn_file_catalog_reader_close(&on->a);
	fzn_file_catalog_reader_close(&on->b);
	on->a_open = on->b_open = false;
	on->reading = false;
	m_progress->hide();
	m_stop->setVisible(restoring());
	if (on->ra < 0 || on->rb < 0)
		say(tr("A version could not be read to its end: %1")
		            .arg(QString::fromUtf8(fzn_file_catalog_err_str((fzn_file_catalog_err_t)(on->ra < 0 ? on->ra : on->rb)))));
	else if (!on->found)
		say(tr("Versions %1 and %2 hold the same.").arg(on->na).arg(on->nb));
	else
		say(tr("%n change(s) from version %1 to %2.", nullptr, (int)on->found).arg(on->na).arg(on->nb));
	shown_acts();
	return FZN_WORK_DONE;
}

void fzn_catalog_view::set_find(const QString &text)
{
	if (m_find->text() != text)
		m_find->setText(text); /* comes back here */
	for (int r = 0; r < m_rows->rowCount(); r++) {
		const QTableWidgetItem *it = m_rows->item(r, 0);

		m_rows->setRowHidden(r, !text.isEmpty() && !(it && it->text().contains(text, Qt::CaseInsensitive)));
	}
}

QStringList fzn_catalog_view::shown() const
{
	QStringList out;

	if (m_rows->isHidden())
		return out;
	for (int r = 0; r < m_rows->rowCount(); r++) {
		QStringList cells;

		for (int c = 0; c < m_rows->columnCount(); c++)
			cells << (m_rows->item(r, c) ? m_rows->item(r, c)->text() : QString());
		while (!cells.isEmpty() && cells.last().isEmpty())
			cells.removeLast();
		out << cells.join(QStringLiteral(" | "));
	}
	return out;
}

int fzn_catalog_view::visible_rows() const
{
	int n = 0;

	for (int r = 0; r < m_rows->rowCount(); r++)
		n += !m_rows->isRowHidden(r);
	return n;
}

/* ------------------------------------------------------------ restore */

static void restore_unset(void *ctx, const char *path, fzn_file_catalog_unset_t what, const char *detail, int error)
{
	auto *on = static_cast<fzn_gui_catalog *>(ctx);
	const std::lock_guard<std::mutex> held(on->lock);

	on->unset.push_back({ QString::fromUtf8(path), detail ? QString::fromUtf8(detail) : QString(), (int)what, error });
}

static int restore_step(void *ctx, const fzn_file_catalog_restore_progress_t *p)
{
	auto *on = static_cast<fzn_gui_catalog *>(ctx);
	{
		const std::lock_guard<std::mutex> held(on->lock);

		on->progress = *p;
	}
	return on->stop_asked ? 1 : 0;
}

/* VERSION CHOSEN MADE AGAIN IN `dir`, which must be empty: on a thread of
 * its own, with a store of its own, as the library does it in one call. */
bool fzn_catalog_view::restore_to(const QString &dir)
{
	const QList<uint64_t> n = chosen_numbers(m_versions, m_on->all);
	const QDir target(dir);

	if (n.size() != 1 || restoring() || !m_on->open)
		return false;
	if (target.exists() && !target.isEmpty(QDir::AllEntries | QDir::Hidden | QDir::System | QDir::NoDotAndDotDot)) {
		say(tr("%1 is not empty. A version is made again only in an empty folder, so that nothing there is written over.")
		            .arg(dir));
		return false;
	}
	if (m_on->worker.joinable())
		m_on->worker.join();
	m_on->number = n[0];
	m_on->target = QDir::cleanPath(dir).toUtf8();
	m_on->store_dir = m_on->dir.toUtf8();
	m_on->stop_asked = false;
	m_on->finished = false;
	m_on->unset.clear();
	memset(&m_on->progress, 0, sizeof m_on->progress);
	m_on->progress.checking = 1;
	memset(&m_on->result, 0, sizeof m_on->result);
	m_on->err = FZN_FILE_CATALOG_OK;
	log(tr("Restoring version %1 of %2 into %3.").arg(n[0]).arg(m_on->dir, dir));
	{
		auto *on = m_on;

		on->worker = std::thread([on]() {
			const std::lock_guard<std::mutex> one(g_restoring);
			fzn_file_catalog_store_t s;
			fzn_file_catalog_err_t err;

			memset(&s, 0, sizeof s);
			err = fzn_file_catalog_store_open(&s, on->store_dir.constData(), 0, &on->hash, &on->aead, &on->rng);
			if (err == FZN_FILE_CATALOG_OK) {
				err = fzn_file_catalog_restore_stepped(&s, on->number, on->target.constData(), restore_unset, restore_step, on,
				                                       &on->result);
				fzn_file_catalog_store_close(&s);
			}
			on->err = err;
			on->finished = true;
		});
	}
	m_progress->setRange(0, 0);
	m_progress->show();
	m_stop->show();
	m_status->setText(tr("Restoring version %1 into %2: checking the version first...").arg(n[0]).arg(dir));
	m_on->restoring = true;
	m_on->restore->start([this]() { return poll_restore(); });
	shown_acts();
	return true;
}

/* WHERE THE RESTORE STANDS, read from its thread ten times a second. */
int fzn_catalog_view::poll_restore()
{
	fzn_file_catalog_restore_progress_t p;

	if (m_on->finished) {
		end_restore();
		return FZN_WORK_DONE;
	}
	{
		const std::lock_guard<std::mutex> held(m_on->lock);

		p = m_on->progress;
	}
	if (!p.checking && p.entries_total) {
		m_progress->setRange(0, 1000);
		m_progress->setValue((int)(1000u * (p.bytes_total ? (double)p.bytes / (double)p.bytes_total
		                                                  : (double)p.entries / (double)p.entries_total)));
		m_status->setText(tr("Restoring version %1 into %2: %3 of %n path(s), %4 of %5.", nullptr, (int)p.entries_total)
		                          .arg(m_on->number)
		                          .arg(QString::fromUtf8(m_on->target))
		                          .arg(p.entries)
		                          .arg(fzn_size_words(p.bytes), fzn_size_words(p.bytes_total)));
	}
	return FZN_WORK_WAIT;
}

void fzn_catalog_view::end_restore()
{
	const QString dir = QString::fromUtf8(m_on->target);

	m_on->worker.join();
	m_on->restoring = false;
	m_progress->hide();
	m_stop->setVisible(m_on->reading);
	if (!m_on->unset.empty()) {
		/* WHAT COULD NOT BE SET, each in a row below, as the command line
		 * says each. */
		if (m_on->reading)
			m_on->read->cancel();
		m_on->mode = fzn_gui_catalog::UNSET;
		rows_for(m_rows, m_find, { tr("Path"), tr("Not set"), tr("Why") }, tr("What the restore could not set"));
		for (const auto &u : m_on->unset)
			put_row(m_rows,
			        { u.path.isEmpty() ? tr("(the top folder)") : u.path,
			          unset_words(u.what) + (u.detail.isEmpty() ? QString() : QStringLiteral(" (%1)").arg(u.detail)),
			          u.error ? QString::fromLocal8Bit(strerror(u.error)) : tr("it reads back otherwise") },
			        m_find->text());
	}
	switch (m_on->err) {
	case FZN_FILE_CATALOG_OK:
		say(tr("Version %1 is made again in %2, every attribute set: %n path(s).", nullptr, (int)m_on->result.entries)
		            .arg(m_on->number)
		            .arg(dir));
		break;
	case FZN_FILE_CATALOG_ERR_INCOMPLETE:
		say(tr("Version %1 is made again in %2, but %n thing(s) could not be set, each listed. Without being root, another's "
		       "ownership, devices and some attributes cannot be.",
		       nullptr, (int)m_on->result.unset)
		            .arg(m_on->number)
		            .arg(dir));
		break;
	case FZN_FILE_CATALOG_ERR_STOPPED:
		say(m_on->progress.checking ? tr("Stopped before anything was made.")
		                            : tr("Stopped. What was made so far is left in %1.").arg(dir));
		break;
	case FZN_FILE_CATALOG_ERR_TARGET:
		say(tr("%1 is not empty, so nothing was restored.").arg(dir));
		break;
	default:
		say(tr("Nothing restored into %1: %2").arg(dir, QString::fromUtf8(fzn_file_catalog_err_str(m_on->err))));
		break;
	}
	shown_acts();
}

void fzn_catalog_view::stop()
{
	if (restoring()) {
		m_on->stop_asked = true;
		log(tr("Stopping the restore into %1.").arg(QString::fromUtf8(m_on->target)));
	}
	if (m_on->reading) {
		m_on->read->cancel();
		m_progress->setVisible(restoring());
		m_stop->setVisible(restoring());
		shown_acts();
	}
}

/* ------------------------------------------------- between the hosts */

QStringList fzn_catalog_view::hosts() const
{
	QStringList out;

	for (const auto &h : std::as_const(m_on->hosts))
		out << h.name;
	return out;
}

QStringList fzn_catalog_view::grants() const
{
	QStringList out;

	for (int r = 0; r < m_grants->rowCount(); r++)
		out << QStringLiteral("%1 | %2 | %3")
		               .arg(m_grants->item(r, 0)->text(), m_grants->item(r, 1)->text(), m_grants->item(r, 2)->text());
	return out;
}

/* HOST, another of this user's, let pull the versions of ROOT -- the store's
 * own root unless a folder in it is named -- from the store chosen. */
bool fzn_catalog_view::grant(int host, const QString &root)
{
	const QString of = root.trimmed().isEmpty() ? m_on->root : QDir::cleanPath(root.trimmed());

	if (host < 0 || host >= m_on->hosts.size())
		return false;
	if (of.isEmpty() || !of.startsWith(QLatin1Char('/'))) {
		say(tr("Name the folder whose versions it may copy, from /."));
		return false;
	}
	if (fzn_rpc_catalog_grant(&m_rpc->c, m_on->hosts[host].key, of.toUtf8().constData(), store().toUtf8().constData())
	    != FZN_RPC_OK) {
		say(tr("Not let: %1").arg(QString::fromUtf8(fzn_gui_rpc_silent(m_rpc))));
		return false;
	}
	say(tr("%1 may copy the versions of %2 from here.").arg(m_on->hosts[host].name, of));
	m_grant_root->clear();
	read_node();
	return true;
}

bool fzn_catalog_view::take_back(int row)
{
	if (row < 0 || row >= (int)m_on->grants.size())
		return false;
	const fzn_rpc_catalog_grant_t g = m_on->grants[(size_t)row];
	const QString name = m_grants->item(row, 0)->text();

	if (fzn_rpc_catalog_revoke(&m_rpc->c, g.host, g.root) != FZN_RPC_OK) {
		say(tr("Not taken back: %1").arg(QString::fromUtf8(fzn_gui_rpc_silent(m_rpc))));
		return false;
	}
	say(tr("%1 may no longer copy the versions of %2.").arg(name, QString::fromUtf8(g.root)));
	read_node();
	return true;
}

/* A HOST'S NEWEST VERSION OF ROOT, and every byte it names, pulled into
 * INTO by the node, which steps it from its loop: asked once, then where it
 * stands read every second until it ends. */
bool fzn_catalog_view::pull(int host, const QString &root, const QString &into)
{
	const QString of = QDir::cleanPath(root.trimmed()), to = QDir::cleanPath(into);

	if (host < 0 || host >= m_on->hosts.size() || m_on->pulling)
		return false;
	if (!of.startsWith(QLatin1Char('/'))) {
		m_pull_status->setText(tr("Name the folder on %1, from /.").arg(m_on->hosts[host].name));
		return false;
	}
	if (fzn_rpc_catalog_pull(&m_rpc->c, m_on->hosts[host].key, of.toUtf8().constData(), to.toUtf8().constData(), 0)
	    != FZN_RPC_OK) {
		m_pull_status->setText(tr("Not copied: %1").arg(QString::fromUtf8(fzn_gui_rpc_silent(m_rpc))));
		log(m_pull_status->text());
		return false;
	}
	m_on->pulling = true;
	m_on->pull_root = of;
	m_on->pull_into = to;
	m_on->pull_host = m_on->hosts[host].name;
	m_pull->setEnabled(false);
	m_pull_status->setText(tr("Asking %1 for its newest version of %2...").arg(m_on->pull_host, of));
	log(m_pull_status->text());
	m_pull_timer->start();
	return true;
}

void fzn_catalog_view::tick()
{
	fzn_rpc_catalog_pull_state_t st;

	if (!m_on->pulling) {
		m_pull_timer->stop();
		return;
	}
	/* ONE ANSWER LOST is not the end of it: the node goes on by itself. */
	if (fzn_rpc_catalog_pull_state(&m_rpc->c, &st) != FZN_RPC_OK)
		return;
	if (m_on->pull_root.toUtf8() != st.root || m_on->pull_into.toUtf8() != st.into)
		return; /* another's, or the node has not begun ours yet */
	switch (st.stage) {
	case FZN_RPC_CATALOG_IDLE:
	case FZN_RPC_CATALOG_ASKING:
	case FZN_RPC_CATALOG_LISTING:
	case FZN_RPC_CATALOG_VERSION:
		m_pull_status->setText(tr("Asking %1 for its newest version of %2...").arg(m_on->pull_host, m_on->pull_root));
		return;
	case FZN_RPC_CATALOG_PIECES:
		m_pull_status->setText(tr("Copying version %1 from %2: %3 of %4.")
		                               .arg(st.number)
		                               .arg(m_on->pull_host)
		                               .arg(fzn_size_words(st.bytes_fetched), fzn_size_words(st.bytes)));
		return;
	case FZN_RPC_CATALOG_DONE:
		m_pull_status->setText(tr("Version %1 of %2 is copied from %3 into %4.")
		                               .arg(st.number)
		                               .arg(m_on->pull_root, m_on->pull_host, m_on->pull_into));
		break;
	case FZN_RPC_CATALOG_FAILED:
		m_pull_status->setText(tr("The copy from %1 stopped: %2 Asked again, it goes on from where it stopped.")
		                               .arg(m_on->pull_host, QString::fromUtf8(st.why)));
		break;
	}
	log(m_pull_status->text());
	m_on->pulling = false;
	m_pull_timer->stop();
	m_pull->setEnabled(true);
	if (st.stage == FZN_RPC_CATALOG_DONE)
		set_store(m_on->pull_into);
}

QString fzn_catalog_view::pull_status() const { return m_pull_status->text(); }

void fzn_catalog_view::show_between(bool on) { m_between->setChecked(on); }

/* A PHONE'S WIDTH, sec 1271: the columns that say least fold away. The rows
 * of acts fit a cover screen's 320 px as they are, which the compact check
 * holds them to; folded at a resize they overlapped the rows below them. */
void fzn_catalog_view::resizeEvent(QResizeEvent *event)
{
	QWidget::resizeEvent(event);
	const bool narrow = fzn_phone_layout(event->size().width());

	m_versions->setColumnHidden(3, narrow);
	m_rows->setColumnWidth(0, m_rows->fontMetrics().averageCharWidth() * (narrow ? 16 : 32));
	if (m_on->mode == fzn_gui_catalog::PATHS)
		m_rows->setColumnHidden(3, narrow);
}
