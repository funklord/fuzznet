/* See catalog_view.h. */
#include "catalog_view.h"
#include "answer_near.h"
#include "catalog_facts.h"
#include "catalog_rows.h"
#include "combo.h"
#include "compact.h"
#include "keep_place.h"
#include "long_work.h"
#include "phone_layout.h"
#include "plain_label.h"
#include "rpc_ask.h"
#include "size_words.h"
#include "tab_as_read.h"
#include <qtkit/qtkit_sheet.h>
#include <qtkit/qtkit_wrapping_label.h>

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
#include <QElapsedTimer>
#include <QFile>
#include <QFileDialog>
#include <QFileInfo>
#include <QFormLayout>
#include <QHash>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QLocale>
#include <QProgressBar>
#include <QPushButton>
#include <QResizeEvent>
#include <QScrollArea>
#include <QSet>
#include <QSignalBlocker>
#include <QTableView>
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

/* HOW LONG ONE STEP OF A READING HOLDS THE WINDOW: paths are read until then,
 * so it answers between them however large the version or slow the disk. A
 * count of them, as this was, held it as long as they took. */
#define STEP_MS 12
/* ROWS A FIND LOOKS IN at a step, a few milliseconds' too. */
#define FIND_ROWS 16384u
/* HOW OFTEN WHERE A PULL STANDS IS ASKED, while one of this view's runs. */
#define PULL_TICK_MS 1000

/* ONE RESTORE OR ONE SCAN IN THE PROGRAM AT A TIME: node/files, which takes a
 * version's bytes and gives them back, keeps buffers of its own that two
 * threads would share. */
static std::mutex g_working;

/* WHAT A RESTORE COULD NOT SET, or a scan (`read`) not read, as the library
 * said it on its thread; put in words on the window's. */
struct catalog_unset {
	QString path, detail;
	int what, error;
	bool read;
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
	uint64_t next = 0; /* the version being read, counting down to `floor`, */
	uint64_t floor = 0; /* the newest listed before, */
	int at = 0;         /* and the row it goes in */
	/* HOW THE STORE WAS when it was listed, which a refresh sets beside how it
	 * is: what opening it said, and its newest version. */
	fzn_file_catalog_err_t opened = FZN_FILE_CATALOG_OK;
	uint64_t latest = 0;
	bool listed = false;
	QSet<uint64_t> want; /* the versions chosen before a listing, not read yet */
	QString unanswered; /* what the node last refused to list, said once */
	bool counting = false;

	/* A READING OF ONE VERSION, or of two side by side. */
	enum { NONE, VERSIONS, PATHS, CHANGES, UNSET } mode = NONE;
	/* THE ROWS SHOWN, and which versions they are of: `now`, and where two
	 * are compared `was`, the earlier. `told` is what UNSET's rows say. */
	fzn_catalog_rows *rows = nullptr;
	uint64_t now = 0, was = 0;
	std::vector<catalog_unset> told;
	fzn_long_work *look = nullptr;
	bool looking = false;
	/* THE LIST OF VERSIONS READ AGAIN once the reading under way ends: a
	 * version was made meanwhile. */
	bool relist = false;
	fzn_file_catalog_reader_t a, b;
	bool a_open = false, b_open = false;
	fzn_file_catalog_entry_t *ea = nullptr, *eb = nullptr;
	int ra = 0, rb = 0;
	uint64_t na = 0, nb = 0, done = 0, of = 0, found = 0;
	fzn_long_work *read = nullptr;
	/* WHETHER EACH IS UNDER WAY, said by the view: a long work still counts
	 * itself running inside the step that ends it. */
	bool reading = false, working = false;

	/* THE PATH WHOSE EVERY FACT IS SHOWN: what restores it. */
	struct {
		bool on = false, folder = false;
		QByteArray path;
		uint64_t number = 0, was = 0; /* the version it is of; the one before, where it was another */
		QList<fzn_catalog_fact> facts;
	} chosen;

	/* A RESTORE OR A SCAN, on its thread. */
	enum { RESTORE, SCAN } job = RESTORE;
	std::thread worker;
	std::atomic<bool> stop_asked{ false }, finished{ false };
	std::mutex lock;
	fzn_file_catalog_restore_progress_t progress;
	fzn_file_catalog_scan_progress_t scanned;
	std::vector<catalog_unset> unset;
	fzn_file_catalog_err_t err = FZN_FILE_CATALOG_OK;
	int errnum = 0;
	fzn_file_catalog_restore_result_t result;
	fzn_file_catalog_scan_result_t made;
	QByteArray target, part, store_dir, tree;
	uint64_t number = 0, about = 0; /* the version restored; the paths the last one held */
	fzn_long_work *work = nullptr;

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
static QString path_words(const QByteArray &path)
{
	return path.isEmpty() ? fzn_catalog_view::tr("(the top folder)") : QString::fromUtf8(path);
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

static void table_ways(QTableView *t, const QString &name)
{
	t->horizontalHeader()->setStretchLastSection(true);
	t->verticalHeader()->hide();
	t->setSelectionBehavior(QAbstractItemView::SelectRows);
	t->setEditTriggers(QAbstractItemView::NoEditTriggers);
	t->setAccessibleName(name);
}

static QTableWidget *table(int columns, const QString &name, QWidget *parent)
{
	auto *t = new QTableWidget(0, columns, parent);

	table_ways(t, name);
	return t;
}

/* A STORE A PULL PUTS VERSIONS IN keeps `incoming` beside them (sec 2056):
 * they are another host's, made there. One made here would take the number
 * of its next, which a pull would then find held already. */
static bool pulled_into(const QString &dir) { return QFileInfo(dir + QStringLiteral("/incoming")).isDir(); }

/* ------------------------------------------------------------- the view */

static QList<uint64_t> chosen_numbers(const QTableWidget *t, const QList<fzn_gui_catalog::version> &all);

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
	memset(&m_on->scanned, 0, sizeof m_on->scanned);
	memset(&m_on->made, 0, sizeof m_on->made);
	m_on->read = new fzn_long_work(this);
	m_on->look = new fzn_long_work(this);
	m_on->work = new fzn_long_work(this);
	m_on->rows = new fzn_catalog_rows(this);
	m_on->rows->words = [this](const fzn_catalog_row &r, int column) { return row_words(r, column); };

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
	m_make = new QPushButton(this);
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
	qtkit_name_clear_button(m_find);
	m_find->hide();
	m_rows = new QTableView(this);
	table_ways(m_rows, tr("The files"));
	m_rows->setModel(m_on->rows);
	m_rows->setSelectionMode(QAbstractItemView::SingleSelection);
	m_rows->setWordWrap(false);
	m_rows->hide();

	/* ONE PATH'S EVERY FACT, sec 2134: beside the rows, or over the view at a
	 * phone's width (`place_detail`). */
	m_detail = new QWidget(this);
	m_detail->setAccessibleName(tr("The path chosen"));
	m_detail->setAutoFillBackground(true);
	m_detail_close = new QPushButton(m_detail);
	m_detail_name = new qtkit_wrapping_label(m_detail);
	m_detail_name->setTextFormat(Qt::PlainText);
	m_detail_name->setWordWrap(true);
	m_detail_name->offer_copy();
	m_detail_name->setFont(bold);
	m_detail_restore = new QPushButton(m_detail);
	m_detail_was = new QPushButton(m_detail);
	auto *facts = new QScrollArea(m_detail);
	facts->setWidgetResizable(true);
	facts->setFrameShape(QFrame::NoFrame);
	facts->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
	facts->setAccessibleName(tr("All that is kept of it"));
	auto *held = new QWidget;
	m_facts = new QFormLayout(held);
	fzn_no_margins(m_facts);
	m_facts->setFieldGrowthPolicy(QFormLayout::AllNonFixedFieldsGrow);
	m_facts->setLabelAlignment(Qt::AlignLeft | Qt::AlignTop);
	facts->setWidget(held);
	auto *detail_col = new QVBoxLayout(m_detail);
	fzn_no_margins(detail_col);
	detail_col->addWidget(m_detail_close, 0, Qt::AlignLeft);
	detail_col->addWidget(m_detail_name);
	detail_col->addWidget(m_detail_restore, 0, Qt::AlignLeft);
	detail_col->addWidget(m_detail_was, 0, Qt::AlignLeft);
	detail_col->addWidget(facts, 1);
	m_detail->hide();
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
	m_grant_host->setPlaceholderText(tr("Choose"));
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
	m_pull_host->setPlaceholderText(tr("Choose"));
	m_pull_host->setSizeAdjustPolicy(QComboBox::AdjustToMinimumContentsLengthWithIcon);
	m_pull_host->setMinimumContentsLength(10);
	m_pull_root = new QLineEdit(m_hosts_box);
	m_pull_root->setPlaceholderText(tr("its folder, as it names it"));
	m_pull_root->setAccessibleName(tr("The folder on that device"));
	m_pull = new QPushButton(tr("Copy into..."), m_hosts_box);
	m_pull->setAccessibleName(tr("Copy its newest version into a folder here"));
	m_pull_stop = new QPushButton(tr("Stop copying"), m_hosts_box);
	m_pull_stop->hide();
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
	between->addWidget(m_pull_stop, 0, Qt::AlignLeft);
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
	col->addWidget(m_make, 0, Qt::AlignLeft);
	col->addWidget(m_none);
	col->addWidget(m_versions, 1);
	col->addLayout(m_acts);
	col->addLayout(progress_row);
	col->addWidget(m_find);
	m_middle = new QHBoxLayout;
	m_middle->addWidget(m_rows, 3);
	col->addLayout(m_middle, 2);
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
	connect(m_make, &QPushButton::clicked, [this]() {
		QString tree = m_on->root;

		const QString into = store();

		if (tree.isEmpty())
			tree = QFileDialog::getExistingDirectory(this, tr("The folder to keep versions of"));
		if (tree.isEmpty())
			return;
		if (store() != into) {
			say(tr("No version is made: another store was chosen meanwhile."));
			return;
		}
		(void)make_version(tree);
	});
	qtkit_choose_by_screen_reader(m_rows, nullptr);
	connect(m_rows->selectionModel(), &QItemSelectionModel::selectionChanged, [this]() { show_detail(); });
	/* AND THE SAME ROW AGAIN, after the phone's own Back closed it. */
	connect(m_rows, &QAbstractItemView::clicked, [this]() {
		if (m_detail->isHidden())
			show_detail();
	});
	connect(m_detail_close, &QPushButton::clicked, [this]() { close_detail(); });
	for (QPushButton *b : { m_detail_restore, m_detail_was }) {
		connect(b, &QPushButton::clicked, [this, b]() {
			/* THE PATH AND ITS VERSION as they were when this was pressed, sec
			 * 2199: a host reads the view again behind the dialog. */
			const auto &c = m_on->chosen;
			const QByteArray path = c.path;
			const uint64_t number = c.number, was = c.was;
			const QString of = m_on->dir;
			const QString dir = QFileDialog::getExistingDirectory(this, tr("Restore it into this folder"));

			if (dir.isEmpty())
				return;
			if (!c.on || c.path != path || c.number != number || c.was != was || m_on->dir != of) {
				say(tr("Nothing is restored: what was chosen changed while the folder was chosen."));
				return;
			}
			(void)restore_path_to(dir, b == m_detail_was);
		});
	}
	connect(m_restore, &QPushButton::clicked, [this]() {
		const QList<uint64_t> numbers = chosen_numbers(m_versions, m_on->all);
		const QString of = m_on->dir;
		const QString dir = QFileDialog::getExistingDirectory(this, tr("Restore into an empty folder"));

		if (dir.isEmpty())
			return;
		if (m_on->dir != of || chosen_numbers(m_versions, m_on->all) != numbers) {
			say(tr("Nothing is restored: what was chosen changed while the folder was chosen."));
			return;
		}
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
	connect(m_grant, &QPushButton::clicked, [this]() { (void)grant(host_chosen(m_grant_host), m_grant_root->text()); });
	connect(m_pull, &QPushButton::clicked, [this]() {
		const QString from = m_pull_host->currentData().toString();
		const QString into = QFileDialog::getExistingDirectory(this, tr("Copy the versions into"));

		if (into.isEmpty())
			return;
		if (m_pull_host->currentData().toString() != from) {
			m_pull_status->setText(tr("Nothing is copied: the device chosen changed while the folder was chosen."));
			return;
		}
		(void)pull(host_chosen(m_pull_host), m_pull_root->text(), into);
	});
	connect(m_pull_stop, &QPushButton::clicked, [this]() { (void)stop_pull(); });
	connect(m_pull_timer, &QTimer::timeout, [this]() { tick(); });
	/* AN ACT's ANSWER UNDER THE ACT, sec 1731. */
	fzn_answer_near(this, m_status);
	shown_acts();
	fzn_tab_as_read(this);
}

fzn_catalog_view::~fzn_catalog_view()
{
	/* A RESTORE OR A SCAN UNDER WAY IS STOPPED, and waited for: it stops at
	 * its next path or MiB, and its thread holds this view's state. */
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

bool fzn_catalog_view::busy() const { return m_on->reading || m_on->working || m_on->looking || m_on->relist; }

bool fzn_catalog_view::restoring() const { return m_on->working && m_on->job == fzn_gui_catalog::RESTORE; }

bool fzn_catalog_view::making() const { return m_on->working && m_on->job == fzn_gui_catalog::SCAN; }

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
		/* AT EVERY REFRESH the same: said when it begins. */
		const QString why = QString::fromUtf8(fzn_gui_rpc_silent(m_rpc));

		if (why != m_on->unanswered)
			log(tr("The node did not list its watchers: %1").arg(why));
		m_on->unanswered = why;
		m_on->watches.clear();
	} else {
		m_on->unanswered.clear();
	}
	/* THE BUTTON SAYS WHAT IT WILL DO, sec 2199: read again here alone, "Watch it"
	 * ended a watch begun elsewhere. */
	watcher_line();
	if (!m_between->isChecked())
		return;
	m_on->grants.clear();
	if (fzn_rpc_catalog_grants_each(&m_rpc->c, grant_kept, m_on) != FZN_RPC_OK) {
		log(tr("The node did not list its grants: %1").arg(QString::fromUtf8(fzn_gui_rpc_silent(m_rpc))));
		m_on->grants.clear();
	}
	m_on->hosts.clear();
	const bool listed = fzn_gui_sibling_list(&m_rpc->c, &siblings) == FZN_RPC_OK;
	if (listed)
		for (size_t i = 0; i < siblings.count; i++) {
			fzn_gui_catalog::host h;
			const auto &e = siblings.entries[i];

			memcpy(h.key, e.host_pubkey, 32);
			h.name = e.name_len ? QString::fromUtf8(e.name, (int)e.name_len) : hex_of(e.host_pubkey).left(8);
			m_on->hosts.append(h);
		}
	/* THE HOST CHOSEN KEPT, by its key; and with the same hosts a chooser is
	 * not touched, or its open list would be closed by every poll. Gone, none
	 * is chosen (sec 2199): the next device was let copy everything instead.
	 * Not answered, the list stands, and host_chosen() finds none until it is. */
	if (listed || m_rpc->c.answered) {
		QList<qtkit_combo_item> items;

		for (const auto &h : std::as_const(m_on->hosts))
			items.append({ h.name, hex_of(h.key) });
		for (QComboBox *c : { m_grant_host, m_pull_host }) {
			const QSignalBlocker quiet(c);

			fzn_fill_choice(c, items);
		}
	}
	fill_grants();
	find_pull();
}

/* THE HOST A CHOOSER STANDS ON, its place in hosts(); -1 for none. */
int fzn_catalog_view::host_chosen(const QComboBox *chooser) const
{
	for (int i = 0; chooser->currentIndex() >= 0 && i < m_on->hosts.size(); i++)
		if (chooser->currentData().toString() == hex_of(m_on->hosts[i].key))
			return i;
	return -1;
}

void fzn_catalog_view::fill_grants()
{
	/* THE GRANT CHOSEN KEPT, by its device and its tree (sec 2199): filled in
	 * place, "Take back" was for whichever grant came to its row. */
	fzn_keep_place place(m_grants, 0, Qt::UserRole);

	m_grants->setRowCount((int)m_on->grants.size());
	for (int i = 0; i < (int)m_on->grants.size(); i++) {
		const auto &g = m_on->grants[(size_t)i];
		const QString key = hex_of(g.host);
		QString name = key.left(8);

		for (const auto &h : std::as_const(m_on->hosts))
			if (!memcmp(h.key, g.host, 32))
				name = h.name;
		auto *who = new QTableWidgetItem(name);

		who->setData(Qt::UserRole, key + QLatin1Char(' ') + QString::fromUtf8(g.root));
		m_grants->setItem(i, 0, who);
		m_grants->setItem(i, 1, new QTableWidgetItem(QString::fromUtf8(g.root)));
		m_grants->setItem(i, 2, new QTableWidgetItem(QString::fromUtf8(g.store)));
	}
	(void)place.restore();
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
	const bool theirs = pulled_into(store());

	m_watch->setVisible(!dir.isEmpty() && (w || (!m_on->root.isEmpty() && !theirs)));
	m_watch->setText(w ? tr("Stop watching") : tr("Watch it"));
	m_make->setVisible(!dir.isEmpty() && !theirs);
	m_make->setText(m_on->root.isEmpty() ? tr("Make the first version...") : tr("Make a version now"));
	if (!w && theirs) {
		m_watcher->setText(tr("Copied from another device, which makes these versions."));
		return;
	}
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
		/* THE ONE SHOWN STAYS, sec 2199: known by its watcher alone, it left the
		 * list as "Stop watching" was pressed, and another store was shown, whose
		 * versions "Restore..." then took. */
		if (!was.isEmpty() && !all.contains(was)) {
			m_on->extra << was;
			all << was;
		}
		all.removeDuplicates();
		QStringList now;

		for (int i = 0; i < m_store->count(); i++)
			now << m_store->itemData(i).toString();
		if (all != now) {
			const QSignalBlocker quiet(m_store);

			m_store->clear();
			for (const QString &d : std::as_const(all))
				m_store->addItem(d == first ? tr("%1 (the usual place)").arg(d) : d, d);
			const int at = m_store->findData(was);
			m_store->setCurrentIndex(at >= 0 ? at : 0);
		}
	}
	take_new();
	return answered;
}

/* WHAT IS NEW IN THE STORE, sec 2149, asked at every poll: nothing chosen,
 * read or shown is let go for it. A version is never written over, so a
 * store whose newest is the one listed has nothing new; one that opens
 * otherwise than it did is listed afresh. */
void fzn_catalog_view::take_new()
{
	fzn_file_catalog_store_t s;
	fzn_file_catalog_err_t err;
	uint64_t latest;

	if (!m_on->listed || m_on->dir != store() || m_on->dir.isEmpty()) {
		list_versions();
		return;
	}
	memset(&s, 0, sizeof s);
	err = fzn_file_catalog_store_open(&s, m_on->dir.toUtf8().constData(), 0, &m_on->hash, &m_on->aead, &m_on->rng);
	latest = err == FZN_FILE_CATALOG_OK ? s.latest : 0;
	if (err == FZN_FILE_CATALOG_OK)
		fzn_file_catalog_store_close(&s);
	if (err != m_on->opened || latest < m_on->latest) {
		log(tr("The store %1 is not as it was: listed again.").arg(m_on->dir));
		list_versions();
		return;
	}
	if (latest > m_on->latest)
		m_on->relist = true;
	watcher_line();
	shown_acts();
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
 * first, each counted once. With `news` those newer than the newest listed
 * are put in above it, and what is chosen and shown stays. */
void fzn_catalog_view::list_versions(bool news)
{
	const QString dir = store();
	fzn_file_catalog_err_t err;

	/* THE VERSIONS CHOSEN, CHOSEN AGAIN as they are read (sec 2199): a store read
	 * anew had its newest chosen, whatever stood there before. */
	if (m_on->listed && m_on->dir == dir) {
		if (!m_on->reading && !m_on->all.isEmpty())
			m_on->want.clear(); /* else as they were: the store was away */
		for (const QModelIndex &i : m_versions->selectionModel()->selectedRows())
			if (i.row() < m_on->all.size())
				m_on->want.insert(m_on->all[i.row()].number);
	} else {
		m_on->want.clear();
	}
	news = news && m_on->open && m_on->dir == dir;
	m_on->relist = false;
	m_on->read->cancel();
	if (m_on->a_open)
		fzn_file_catalog_reader_close(&m_on->a);
	if (m_on->b_open)
		fzn_file_catalog_reader_close(&m_on->b);
	m_on->a_open = m_on->b_open = false;
	if (m_on->open)
		fzn_file_catalog_store_close(&m_on->store);
	m_on->open = false;
	/* A LIST STOPPED before it was whole is not gone on with. */
	m_on->floor = news ? m_on->latest : 0;
	m_on->at = 0;
	m_on->listed = true;
	m_on->latest = 0;
	m_on->dir = dir;
	m_none->hide();
	if (!news) {
		m_on->all.clear();
		m_on->root.clear();
		m_versions->setRowCount(0);
	}
	if (m_on->mode != fzn_gui_catalog::UNSET && !news) {
		m_rows->hide();
		m_find->hide();
		close_detail();
		m_on->mode = fzn_gui_catalog::NONE;
	}
	memset(&m_on->store, 0, sizeof m_on->store);
	if (dir.isEmpty()) {
		m_none->setText(tr("There is no folder of versions here: neither XDG_DATA_HOME nor HOME is set."));
		m_none->show();
	} else if ((err = fzn_file_catalog_store_open(&m_on->store, dir.toUtf8().constData(), 0, &m_on->hash, &m_on->aead,
	                                              &m_on->rng))
	           != FZN_FILE_CATALOG_OK) {
		/* GONE BETWEEN the poll and this: what was listed is let go. */
		if (news) {
			list_versions();
			return;
		}
		m_on->opened = err;
		m_none->setText(err == FZN_FILE_CATALOG_ERR_ABSENT
		                        ? tr("No versions are kept in %1 yet. Make the first here, of any folder; diskcfgd's backups "
		                             "make them every night.")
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
		m_on->opened = FZN_FILE_CATALOG_OK;
		m_on->latest = m_on->next = m_on->store.latest;
		if (!m_on->store.latest) {
			m_none->setText(tr("No versions are kept in %1 yet.").arg(dir));
			m_none->show();
		} else {
			fzn_file_catalog_reader_t r;

			if (fzn_file_catalog_reader_open(&m_on->store, m_on->store.latest, &r) == FZN_FILE_CATALOG_OK) {
				m_on->root = QString::fromUtf8(r.root);
				fzn_file_catalog_reader_close(&r);
			}
			m_on->counting = false;
			m_on->done = 0;
			m_on->of = m_on->latest - m_on->floor;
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

/* ONE STEP OF THE LIST: a version opened, or STEP_MS of its paths counted, or its row put in. A version read once is taken as it was. */
int fzn_catalog_view::step_versions()
{
	auto *on = m_on;
	const QString key = on->dir + QLatin1Char('\n') + QString::number(on->next);

	if (on->next <= on->floor) {
		on->reading = false;
		m_progress->hide();
		m_stop->setVisible(m_on->working);
		shown_acts();
		log(tr("%n version(s) of %1 listed.", nullptr, (int)on->all.size()).arg(on->dir));
		return FZN_WORK_DONE;
	}
	m_progress->show();
	m_stop->show();
	if (!on->counting && on->known.contains(key)) {
		on->all.insert(on->at, on->known.value(key));
	} else {
		if (!on->counting) {
			fzn_gui_catalog::version v;
			const fzn_file_catalog_err_t err = fzn_file_catalog_reader_open(&on->store, on->next, &on->a);

			if (err != FZN_FILE_CATALOG_OK) {
				v.number = on->next;
				v.damaged = true;
				v.why = QString::fromUtf8(fzn_file_catalog_err_str(err));
				on->all.insert(on->at, v);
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
		QElapsedTimer t;

		t.start();
		on->ra = 1;
		for (unsigned i = 0; (i % 128u || t.elapsed() < STEP_MS)
		                     && (on->ra = fzn_file_catalog_reader_next(&on->a, &on->ea)) == 1; i++)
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
			on->all.insert(on->at, v);
		}
	}
next:
	/* A ROW PUT IN moves those below with what is chosen of them. */
	m_versions->insertRow(on->at);
	version_row(m_versions, on->at, on->all[on->at]);
	if (on->want.remove(on->all[on->at].number))
		m_versions->selectionModel()->select(m_versions->model()->index(on->at, 0),
		                                     QItemSelectionModel::Select | QItemSelectionModel::Rows);
	else if (on->all.size() == 1 && on->want.isEmpty())
		m_versions->selectRow(0);
	on->at++;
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
	m_restore->setEnabled(n.size() == 1 && !m_on->working);
	m_make->setEnabled(!m_on->working);
	m_detail_restore->setEnabled(!m_on->working);
	m_detail_was->setEnabled(!m_on->working);
	m_store->setEnabled(!m_on->working);
	m_other->setEnabled(!m_on->working);
	/* A VERSION MADE WHILE THE VIEW READ is listed once it has: here, as each
	 * reading's end comes by; not within the step that ends it. */
	if (m_on->relist && !reading) {
		QTimer::singleShot(0, this, [this]() {
			if (m_on->relist && !m_on->reading)
				list_versions(true);
		});
	}
}

/* ------------------------------------------------------- what is shown */

/* A ROW'S WORDS, made as it is drawn or looked in. */
QString fzn_catalog_view::row_words(const fzn_catalog_row &r, int column) const
{
	if (r.kind == fzn_catalog_row::UNSET) {
		const catalog_unset &u = m_on->told[r.unset];

		if (column == 0)
			return u.path.isEmpty() ? tr("(the top folder)") : u.path;
		if (column == 1)
			return (u.read ? step_words(u.what) : unset_words(u.what))
			       + (u.detail.isEmpty() ? QString() : QStringLiteral(" (%1)").arg(u.detail));
		return u.error ? QString::fromLocal8Bit(strerror(u.error)) : u.read ? QString() : tr("it reads back otherwise");
	}
	if (column == 0)
		return r.path_len ? QString::fromUtf8(r.path, (qsizetype)r.path_len) : tr("(the top folder)");
	if (r.kind == fzn_catalog_row::PATH) {
		switch (column) {
		case 1:
			return r.step ? step_words(r.step)
			              : type_words((fzn_file_catalog_type_t)r.type) + (r.mount ? tr(", mounted") : QString());
		case 2:
			return r.step                                ? QString()
			       : r.type == FZN_FILE_CATALOG_REGULAR ? fzn_size_words(r.size)
			       : r.type == FZN_FILE_CATALOG_SYMLINK
			               ? QString::fromUtf8(r.path + r.path_len, (qsizetype)r.target_len)
			               : QString();
		default: return r.step ? QString() : when_words(r.modified);
		}
	}
	if (column == 1)
		return r.kind == fzn_catalog_row::GONE ? tr("gone") : r.kind == fzn_catalog_row::ADDED ? tr("added") : tr("changed");
	return r.kind == fzn_catalog_row::CHANGED ? diff_words(r.differs) : r.step ? step_words(r.step) : QString();
}

static fzn_catalog_row row_of(const fzn_file_catalog_entry_t *e, int kind, uint64_t at)
{
	fzn_catalog_row r;

	r.kind = (uint8_t)kind;
	r.at = at;
	r.step = (uint8_t)e->step;
	r.type = (uint8_t)e->type;
	r.mount = (uint8_t)(e->mount != 0);
	r.size = e->size;
	r.modified = e->mtime.s;
	r.link = e->step ? 0 : e->link_group;
	return r;
}

/* THE ROWS BEGUN, their columns as wide as what they will hold: measured
 * here by its longest words, as nobody can ask a million rows. */
void fzn_catalog_view::begin_rows(int mode, const QStringList &heads, const QString &name)
{
	const QFontMetrics fm = m_rows->fontMetrics();
	int middle = 0;

	close_detail();
	m_on->look->cancel();
	m_on->mode = (decltype(m_on->mode))mode;
	m_on->rows->begin(heads);
	m_on->rows->find(m_find->text());
	m_rows->setAccessibleName(name);
	for (int c = 0; c < heads.size(); c++)
		m_rows->setColumnHidden(c, false);
	if (mode == fzn_gui_catalog::PATHS) {
		for (int t = FZN_FILE_CATALOG_REGULAR; t <= FZN_FILE_CATALOG_SOCKET; t++)
			middle = qMax(middle, fm.horizontalAdvance(type_words((fzn_file_catalog_type_t)t)));
		m_rows->setColumnWidth(2, fm.horizontalAdvance(fzn_size_words(1023ull * 1024ull * 1024ull)) + 2 * fm.averageCharWidth());
	} else if (mode == fzn_gui_catalog::CHANGES) {
		for (const QString &w : { tr("gone"), tr("added"), tr("changed"), heads[1] })
			middle = qMax(middle, fm.horizontalAdvance(w));
	} else {
		middle = fm.averageCharWidth() * 30;
	}
	m_rows->setColumnWidth(1, middle + 2 * fm.averageCharWidth());
	fold_columns(width());
	m_rows->show();
	m_find->show();
}

/* WHAT A FIND HAS NOT YET LOOKED IN, looked in: now, and in steps where that
 * is not all. */
void fzn_catalog_view::look()
{
	if (m_on->looking || !m_on->rows->match(FIND_ROWS))
		return;
	m_on->looking = true;
	m_on->look->start(
	        [this]() {
		        if (m_on->rows->match(FIND_ROWS))
			        return (int)FZN_WORK_MORE;
		        m_on->looking = false;
		        return (int)FZN_WORK_DONE;
	        },
	        [this]() { m_on->looking = false; });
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
	m_on->na = n[0];
	m_on->done = m_on->found = 0;
	m_on->of = 0;
	for (const auto &v : std::as_const(m_on->all))
		if (v.number == n[0])
			m_on->of = v.paths + v.unread;
	m_on->now = n[0];
	m_on->was = 0;
	begin_rows(fzn_gui_catalog::PATHS, { tr("Path"), tr("Type"), tr("Size"), tr("Modified") },
	           tr("The files of version %1").arg(n[0]));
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
	QElapsedTimer t;

	t.start();
	m_progress->show();
	m_stop->show();
	on->ra = 1;
	for (unsigned i = 0; (i % 128u || t.elapsed() < STEP_MS) && (on->ra = fzn_file_catalog_reader_next(&on->a, &on->ea)) == 1;
	     i++) {
		const fzn_file_catalog_entry_t *e = on->ea;

		on->done++;
		on->rows->add(row_of(e, fzn_catalog_row::PATH, on->a.item_at), e->path, e->path_len, e->target,
		              !e->step && e->type == FZN_FILE_CATALOG_SYMLINK ? e->target_len : 0);
	}
	on->rows->flush();
	look();
	m_progress->setValue((int)qMin<uint64_t>(on->done, INT32_MAX));
	if (on->ra == 1)
		return FZN_WORK_MORE;
	fzn_file_catalog_reader_close(&on->a);
	on->a_open = false;
	on->reading = false;
	m_progress->setVisible(m_on->working);
	m_stop->setVisible(m_on->working);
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
	m_on->na = from;
	m_on->nb = to;
	m_on->done = m_on->found = 0;
	m_on->of = 0;
	for (const auto &v : std::as_const(m_on->all))
		if (v.number == to)
			m_on->of = v.paths + v.unread;
	m_on->ra = fzn_file_catalog_reader_next(&m_on->a, &m_on->ea);
	m_on->rb = fzn_file_catalog_reader_next(&m_on->b, &m_on->eb);
	m_on->now = to;
	m_on->was = from;
	begin_rows(fzn_gui_catalog::CHANGES, { tr("Path"), tr("Change"), tr("What") },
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
 * they are, as `catalog-diff` does, for STEP_MS at a time. */
int fzn_catalog_view::step_changes()
{
	auto *on = m_on;
	QElapsedTimer t;

	t.start();
	m_progress->show();
	m_stop->show();
	for (unsigned i = 0; (i % 128u || t.elapsed() < STEP_MS) && (on->ra == 1 || on->rb == 1); i++) {
		const int c = on->ra != 1 ? 1 : on->rb != 1 ? -1 : item_cmp(on->ea, on->eb);

		if (c < 0) {
			on->rows->add(row_of(on->ea, fzn_catalog_row::GONE, on->a.item_at), on->ea->path, on->ea->path_len);
			on->found++;
			on->ra = fzn_file_catalog_reader_next(&on->a, &on->ea);
		} else if (c > 0) {
			on->rows->add(row_of(on->eb, fzn_catalog_row::ADDED, on->b.item_at), on->eb->path, on->eb->path_len);
			on->found++;
			on->done++;
			on->rb = fzn_file_catalog_reader_next(&on->b, &on->eb);
		} else {
			const uint32_t d = fzn_file_catalog_differs(on->ea, on->eb) & FZN_FILE_CATALOG_DIFF_STATE;

			if (d) {
				fzn_catalog_row r = row_of(on->eb, fzn_catalog_row::CHANGED, on->b.item_at);

				r.was_at = on->a.item_at;
				r.differs = d;
				on->rows->add(r, on->eb->path, on->eb->path_len);
				on->found++;
			}
			on->done++;
			on->ra = fzn_file_catalog_reader_next(&on->a, &on->ea);
			on->rb = fzn_file_catalog_reader_next(&on->b, &on->eb);
		}
	}
	on->rows->flush();
	look();
	m_progress->setValue((int)qMin<uint64_t>(on->done, INT32_MAX));
	if (on->ra == 1 || on->rb == 1)
		return FZN_WORK_MORE;
	fzn_file_catalog_reader_close(&on->a);
	fzn_file_catalog_reader_close(&on->b);
	on->a_open = on->b_open = false;
	on->reading = false;
	m_progress->setVisible(m_on->working);
	m_stop->setVisible(m_on->working);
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
	if (m_find->text() != text) {
		m_find->setText(text); /* comes back here */
		return;
	}
	m_on->look->cancel();
	m_on->rows->find(text);
	look();
}

QStringList fzn_catalog_view::shown() const
{
	QStringList out;

	if (m_rows->isHidden())
		return out;
	for (int r = 0; r < m_on->rows->rowCount(); r++) {
		QStringList cells;

		for (int c = 0; c < m_on->rows->columnCount(); c++)
			cells << row_words(*m_on->rows->row(r), c);
		while (!cells.isEmpty() && cells.last().isEmpty())
			cells.removeLast();
		out << cells.join(QStringLiteral(" | "));
	}
	return out;
}

int fzn_catalog_view::visible_rows() const { return m_rows->isHidden() ? 0 : m_on->rows->rowCount(); }

/* ------------------------------------------------- one path's facts */

void fzn_catalog_view::choose_path(int row)
{
	m_rows->clearSelection();
	m_rows->selectRow(row);
}

/* AN ITEM OF A VERSION READ AGAIN where the row says it is: its facts. The
 * version was read to its end to list it, or is being. */
static bool facts_at(const fzn_file_catalog_store_t *store, uint64_t number, uint64_t at, QList<fzn_catalog_fact> *facts,
                     bool *folder, QString *why)
{
	fzn_file_catalog_reader_t r;
	fzn_file_catalog_entry_t *e = nullptr;
	const fzn_file_catalog_err_t err = fzn_file_catalog_reader_open(store, number, &r);
	int rc;

	if (err != FZN_FILE_CATALOG_OK) {
		*why = QString::fromUtf8(fzn_file_catalog_err_str(err));
		return false;
	}
	rc = fzn_file_catalog_reader_at(&r, at, &e);
	if (rc != 1)
		*why = QString::fromUtf8(fzn_file_catalog_err_str(rc < 0 ? (fzn_file_catalog_err_t)rc : FZN_FILE_CATALOG_ERR_DAMAGED));
	else if (e->step)
		facts->append({ fzn_catalog_view::tr("Not kept whole"),
		                e->error ? QStringLiteral("%1: %2").arg(step_words(e->step), QString::fromLocal8Bit(strerror((int)e->error)))
		                         : step_words(e->step) });
	else {
		*facts = fzn_catalog_facts(e, type_words(e->type));
		*folder = e->type == FZN_FILE_CATALOG_DIRECTORY;
	}
	fzn_file_catalog_reader_close(&r);
	return rc == 1;
}

/* THE PATH CHOSEN, all that is kept of it: beside the rows, or over the
 * view at a phone's width. */
void fzn_catalog_view::show_detail()
{
	const QModelIndexList picked = m_rows->selectionModel()->selectedRows();
	const fzn_catalog_row *r = picked.isEmpty() ? nullptr : m_on->rows->row(picked.first().row());
	auto &c = m_on->chosen;
	QString why;

	if (!r)
		return;
	c.path = QByteArray(r->path, (qsizetype)r->path_len);
	c.facts.clear();
	c.number = c.was = 0;
	c.folder = false;
	if (r->kind == fzn_catalog_row::UNSET) {
		const QStringList heads{ tr("What"), tr("Why") };

		c.path = m_on->told[r->unset].path.toUtf8();
		for (int i = 1; i < 3; i++)
			if (!row_words(*r, i).isEmpty())
				c.facts.append({ heads[i - 1], row_words(*r, i) });
	} else if (!m_on->open) {
		return;
	} else {
		const uint64_t of = r->kind == fzn_catalog_row::GONE ? m_on->was : m_on->now;
		QList<fzn_catalog_fact> before;
		bool was_folder = false;

		if (!facts_at(&m_on->store, of, r->at, &c.facts, &c.folder, &why)
		    || (r->kind == fzn_catalog_row::CHANGED && !facts_at(&m_on->store, m_on->was, r->was_at, &before, &was_folder, &why))) {
			say(tr("%1 could not be read in version %2: %3").arg(path_words(c.path)).arg(of).arg(why));
			return;
		}
		if (r->kind == fzn_catalog_row::CHANGED) {
			c.facts = fzn_catalog_moved(before, c.facts);
			c.was = m_on->was;
		}
		/* ITS OTHER NAMES, where the rows are all of the version's. */
		if (r->link && r->kind == fzn_catalog_row::PATH) {
			QStringList names;

			for (const auto &o : m_on->rows->all())
				if (o.link == r->link && &o != r && names.size() < FZN_CATALOG_FACT_LINES)
					names << QString::fromUtf8(o.path, (qsizetype)o.path_len);
			if (!names.isEmpty())
				c.facts.append({ tr("The same file"), names.join(QLatin1Char('\n')) });
		}
		if (!r->step)
			c.number = of;
	}
	c.on = true;
	log(tr("All that is kept of %1 shown.").arg(path_words(c.path)));
	m_detail_name->setText(path_words(c.path));
	m_detail_restore->setVisible(c.number != 0);
	m_detail_restore->setText(c.was ? tr("Restore version %1's...").arg(c.number) : tr("Restore this..."));
	m_detail_restore->setAccessibleName(tr("Restore %1 as it is in version %2").arg(path_words(c.path)).arg(c.number));
	m_detail_was->setVisible(c.was != 0);
	m_detail_was->setText(tr("Restore version %1's...").arg(c.was));
	m_detail_was->setAccessibleName(tr("Restore %1 as it was in version %2").arg(path_words(c.path)).arg(c.was));
	while (m_facts->rowCount())
		m_facts->removeRow(0);
	for (const auto &f : std::as_const(c.facts)) {
		auto *value = new qtkit_wrapping_label(f.value, m_facts->parentWidget());

		value->setTextFormat(Qt::PlainText);
		value->setWordWrap(true);
		value->offer_copy();
		value->setAccessibleName(QStringLiteral("%1: %2").arg(f.name, f.value));
		m_facts->addRow(fzn_plain_label(f.name, m_facts->parentWidget()), value);
	}
	place_detail();
}

/* WHETHER THE FACTS COVER THE VIEW: at a phone's width, and in a window as
 * low as a terminal, where beside the rows there is room for a line of them. */
bool fzn_catalog_view::detail_covers() const
{
	return fzn_phone_layout(width()) || height() < 30 * fontMetrics().lineSpacing();
}

/* WHERE THE FACTS STAND: beside the rows, two parts to their three; or over
 * all of the view, Back closing them. */
void fzn_catalog_view::place_detail()
{
	const bool cover = detail_covers();

	if (!m_on->chosen.on)
		return;
	m_detail_close->setText(cover ? tr("Back") : tr("Close"));
	m_detail_close->setAccessibleName(cover ? tr("Back to the paths") : tr("Close what is kept of this path"));
	m_facts->setRowWrapPolicy(fzn_phone_layout(width()) ? QFormLayout::WrapLongRows : QFormLayout::DontWrapRows);
	if (cover) {
		m_middle->removeWidget(m_detail);
		m_detail->setGeometry(rect());
		if (m_detail->isHidden()) {
			m_detail->show();
			qtkit_note_open_sheet(m_detail);
		}
		m_detail->raise();
	} else {
		if (m_middle->indexOf(m_detail) < 0)
			m_middle->addWidget(m_detail, 2);
		m_detail->show();
	}
	fzn_tab_as_read(this);
}

void fzn_catalog_view::close_detail()
{
	m_on->chosen.on = false;
	m_detail->hide();
	m_rows->clearSelection();
}

QStringList fzn_catalog_view::detail() const
{
	QStringList out;

	if (!m_on->chosen.on || m_detail->isHidden())
		return out;
	out << m_detail_name->text();
	for (const auto &f : std::as_const(m_on->chosen.facts))
		out << QStringLiteral("%1 | %2").arg(f.name, f.value);
	return out;
}

/* ---------------------------------------------- a restore, and a scan */

static void restore_unset(void *ctx, const char *path, fzn_file_catalog_unset_t what, const char *detail, int error)
{
	auto *on = static_cast<fzn_gui_catalog *>(ctx);
	const std::lock_guard<std::mutex> held(on->lock);

	on->unset.push_back({ QString::fromUtf8(path), detail ? QString::fromUtf8(detail) : QString(), (int)what, error, false });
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

static void scan_unread(void *ctx, const char *path, int step, int error)
{
	auto *on = static_cast<fzn_gui_catalog *>(ctx);
	const std::lock_guard<std::mutex> held(on->lock);

	on->unset.push_back({ QString::fromUtf8(path), QString(), step, error, true });
}

static int scan_step(void *ctx, const fzn_file_catalog_scan_progress_t *p)
{
	auto *on = static_cast<fzn_gui_catalog *>(ctx);
	{
		const std::lock_guard<std::mutex> held(on->lock);

		on->scanned = *p;
	}
	return on->stop_asked ? 1 : 0;
}

/* THE WORK ON ITS THREAD, with a store of its own: the library does each in
 * one call. */
static void work_whole(fzn_gui_catalog *on)
{
	const std::lock_guard<std::mutex> one(g_working);
	const bool making = on->job == fzn_gui_catalog::SCAN;
	fzn_file_catalog_store_t s;
	fzn_file_catalog_err_t err;

	memset(&s, 0, sizeof s);
	errno = 0;
	err = fzn_file_catalog_store_open(&s, on->store_dir.constData(), making, &on->hash, &on->aead, &on->rng);
	if (err == FZN_FILE_CATALOG_OK) {
		err = making ? fzn_file_catalog_scan_stepped(&s, on->tree.constData(), 0, 0, scan_unread, scan_step, on, &on->made)
		             : fzn_file_catalog_restore_part(&s, on->number, on->part.constData(), on->target.constData(), restore_unset,
		                                             restore_step, on, &on->result);
		on->errnum = errno;
		fzn_file_catalog_store_close(&s);
	} else {
		on->errnum = errno;
	}
	on->err = err;
	on->finished = true;
}

void fzn_catalog_view::begin_work(int job)
{
	auto *on = m_on;

	if (on->worker.joinable())
		on->worker.join();
	on->job = (decltype(on->job))job;
	on->store_dir = on->dir.toUtf8();
	on->stop_asked = false;
	on->finished = false;
	on->unset.clear();
	memset(&on->progress, 0, sizeof on->progress);
	on->progress.checking = 1;
	memset(&on->scanned, 0, sizeof on->scanned);
	memset(&on->result, 0, sizeof on->result);
	memset(&on->made, 0, sizeof on->made);
	on->err = FZN_FILE_CATALOG_OK;
	on->errnum = 0;
	on->worker = std::thread([on]() { work_whole(on); });
	m_progress->setRange(0, 0);
	m_progress->show();
	m_stop->show();
	m_stop->setEnabled(true);
	on->working = true;
	on->work->start([this]() { return poll_work(); });
	shown_acts();
}

/* VERSION CHOSEN MADE AGAIN IN `dir`, which must be empty. */
bool fzn_catalog_view::restore_to(const QString &dir)
{
	const QList<uint64_t> n = chosen_numbers(m_versions, m_on->all);
	const QDir target(dir);

	if (n.size() != 1 || m_on->working || !m_on->open)
		return false;
	if (target.exists() && !target.isEmpty(QDir::AllEntries | QDir::Hidden | QDir::System | QDir::NoDotAndDotDot)) {
		say(tr("%1 is not empty. A version is made again only in an empty folder, so that nothing there is written over.")
		            .arg(dir));
		return false;
	}
	m_on->number = n[0];
	m_on->part.clear();
	m_on->target = QDir::cleanPath(dir).toUtf8();
	log(tr("Restoring version %1 of %2 into %3.").arg(n[0]).arg(m_on->dir, dir));
	m_status->setText(tr("Restoring version %1 into %2: checking the version first...").arg(n[0]).arg(dir));
	begin_work(fzn_gui_catalog::RESTORE);
	return true;
}

/* A NAME FREE IN `dir`: the path's own, or that with the version it is of --
 * and a count where even that is there. Never one in use: what is there is
 * never written over, and the library refuses it besides. */
static QString free_name(const QString &dir, const QString &name, bool folder, uint64_t number)
{
	const QFileInfo parts(name);
	/* `.profile` is a name and not an ending; nor has a folder one. */
	const bool ends = !folder && !parts.completeBaseName().isEmpty() && !parts.suffix().isEmpty();
	const QString stem = ends ? parts.completeBaseName() : name, end = ends ? QLatin1Char('.') + parts.suffix() : QString();
	const auto there = [&dir](const QString &n) {
		const QFileInfo at(dir + QLatin1Char('/') + n);

		return at.exists() || at.isSymLink();
	};
	QString as = name;

	for (int k = 1; there(as) && k < 10000; k++)
		as = k == 1 ? fzn_catalog_view::tr("%1 (version %2)%3").arg(stem).arg(number).arg(end)
		            : fzn_catalog_view::tr("%1 (version %2, %3)%4").arg(stem).arg(number).arg(k).arg(end);
	return as;
}

/* THE PATH WHOSE FACTS ARE SHOWN, a file or a folder with all in it, made
 * again in the folder `dir` by its own name, or beside what has it. */
bool fzn_catalog_view::restore_path_to(const QString &dir, bool before)
{
	const auto &c = m_on->chosen;
	const uint64_t number = before ? c.was : c.number;
	const QString in = QDir::cleanPath(dir);
	QString name = QString::fromUtf8(c.path.mid(c.path.lastIndexOf('/') + 1));

	if (!c.on || !number || m_on->working || !m_on->open)
		return false;
	if (name.isEmpty())
		name = QDir(m_on->root).dirName();
	if (name.isEmpty())
		name = tr("restored");
	if (!QFileInfo(in).isDir()) {
		say(tr("%1 is not a folder, so nothing is restored into it.").arg(dir));
		return false;
	}
	m_on->number = number;
	m_on->part = c.path;
	m_on->target = (in == QStringLiteral("/") ? QString() : in).toUtf8() + '/' + free_name(in, name, c.folder, number).toUtf8();
	log(tr("Restoring %1 of version %2 of %3 as %4.")
	            .arg(path_words(c.path))
	            .arg(number)
	            .arg(m_on->dir, QString::fromUtf8(m_on->target)));
	m_status->setText(tr("Restoring %1 of version %2: checking the version first...").arg(path_words(c.path)).arg(number));
	/* COVERING THE VIEW, the facts cover where this is said. */
	if (detail_covers())
		close_detail();
	begin_work(fzn_gui_catalog::RESTORE);
	return true;
}

/* A VERSION MADE NOW of `tree`, sec 2133: what `fuzznet catalog-scan` does,
 * its journal used where the node keeps one, on a thread and stopped at will,
 * with nothing kept of a scan stopped but bytes the next would put. */
bool fzn_catalog_view::make_version(const QString &tree)
{
	const QString dir = store(), of = QFileInfo(tree).canonicalFilePath();
	const QFileInfo at(dir);

	if (m_on->working || dir.isEmpty())
		return false;
	if (pulled_into(dir)) {
		say(tr("The versions in %1 are copied from another device, which makes them; one made here would stand in the way of its "
		       "next.")
		            .arg(dir));
		return false;
	}
	if (of.isEmpty() || !QFileInfo(of).isDir()) {
		say(tr("%1 is not a folder here, so no version of it can be made.").arg(tree));
		return false;
	}
	/* AN EMPTY FOLDER CHOSEN to keep versions in is made its owner's alone:
	 * the library would refuse it, and they asked for versions there. */
	if (at.isDir() && QDir(dir).isEmpty(QDir::AllEntries | QDir::Hidden | QDir::System | QDir::NoDotAndDotDot)) {
		(void)QFile::setPermissions(dir, QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner);
		log(tr("%1 is empty and made its owner's alone, to keep versions in.").arg(dir));
	} else if (!at.exists() && !QDir().mkpath(at.path())) {
		say(tr("%1 could not be made, so there is nowhere to keep a version.").arg(at.path()));
		return false;
	}
	m_on->tree = of.toUtf8();
	m_on->about = 0;
	for (const auto &v : std::as_const(m_on->all))
		if (!v.damaged && !m_on->about)
			m_on->about = v.paths;
	log(tr("Making a version of %1 in %2.").arg(of, dir));
	m_status->setText(tr("Making a version of %1...").arg(of));
	begin_work(fzn_gui_catalog::SCAN);
	return true;
}

/* WHERE THE WORK STANDS, read from its thread ten times a second. */
int fzn_catalog_view::poll_work()
{
	fzn_file_catalog_restore_progress_t p;
	fzn_file_catalog_scan_progress_t s;

	if (m_on->finished) {
		m_on->job == fzn_gui_catalog::SCAN ? end_scan() : end_restore();
		return FZN_WORK_DONE;
	}
	{
		const std::lock_guard<std::mutex> held(m_on->lock);

		p = m_on->progress;
		s = m_on->scanned;
	}
	/* WHILE A VERSION IS READ for its files, the bar is the reading's. */
	if (making()) {
		const QString tree = QString::fromUtf8(m_on->tree), read = fzn_size_words(s.bytes_read);
		const QString paths = QLocale().toString((qulonglong)s.entries);

		if (!m_on->reading) {
			/* HOW MANY THERE ARE is known only of the last version. */
			m_progress->setRange(0, m_on->about && !s.finishing ? 1000 : 0);
			if (m_on->about)
				m_progress->setValue((int)qMin<uint64_t>(1000u * s.entries / m_on->about, 1000u));
		}
		m_stop->setEnabled(!s.finishing || m_on->reading);
		m_status->setText(s.finishing    ? tr("Making a version of %1: every path is read, and it is being written down.").arg(tree)
		                  : m_on->about ? tr("Making a version of %1: %2 of about %3 paths, %4 read.")
		                                          .arg(tree, paths, QLocale().toString((qulonglong)m_on->about), read)
		                                : tr("Making the first version of %1: %2 paths so far, %3 read.").arg(tree, paths, read));
		return FZN_WORK_WAIT;
	}
	if (!p.checking && p.entries_total) {
		const QString counted = tr("%1 of %n path(s), %2 of %3", nullptr, (int)p.entries_total)
		                                .arg(p.entries)
		                                .arg(fzn_size_words(p.bytes), fzn_size_words(p.bytes_total));

		if (!m_on->reading) {
			m_progress->setRange(0, 1000);
			m_progress->setValue((int)(1000u * (p.bytes_total ? (double)p.bytes / (double)p.bytes_total
			                                                  : (double)p.entries / (double)p.entries_total)));
		}
		m_status->setText(m_on->part.isEmpty() ? tr("Restoring version %1 into %2: %3.")
		                                                 .arg(m_on->number)
		                                                 .arg(QString::fromUtf8(m_on->target), counted)
		                                       : tr("Restoring %1 of version %2: %3.")
		                                                 .arg(path_words(m_on->part))
		                                                 .arg(m_on->number)
		                                                 .arg(counted));
	}
	return FZN_WORK_WAIT;
}

/* THE THREAD OVER, and what it could not set or read listed below, each in
 * a row, as the command line says each. */
void fzn_catalog_view::end_work(const QStringList &heads, const QString &name)
{
	m_on->worker.join();
	m_on->working = false;
	m_stop->setEnabled(true);
	if (!m_on->unset.empty()) {
		if (m_on->reading)
			m_on->read->cancel();
		m_on->told = std::move(m_on->unset);
		m_on->unset.clear();
		begin_rows(fzn_gui_catalog::UNSET, heads, name);
		for (size_t i = 0; i < m_on->told.size(); i++) {
			fzn_catalog_row r;

			r.kind = fzn_catalog_row::UNSET;
			r.unset = (uint32_t)i;
			m_on->rows->add(r, nullptr, 0);
		}
		m_on->rows->flush();
		look();
	}
	m_progress->setVisible(m_on->reading);
	m_stop->setVisible(m_on->reading);
}

void fzn_catalog_view::end_restore()
{
	const QString dir = QString::fromUtf8(m_on->target), part = path_words(m_on->part);
	const bool whole = m_on->part.isEmpty();

	end_work({ tr("Path"), tr("Not set"), tr("Why") }, tr("What the restore could not set"));
	switch (m_on->err) {
	case FZN_FILE_CATALOG_OK:
		say(whole ? tr("Version %1 is made again in %2, every attribute set: %n path(s).", nullptr, (int)m_on->result.entries)
		                    .arg(m_on->number)
		                    .arg(dir)
		          : tr("%1 of version %2 is made again as %3, every attribute set: %n path(s).", nullptr,
		               (int)m_on->result.entries)
		                    .arg(part)
		                    .arg(m_on->number)
		                    .arg(dir));
		break;
	case FZN_FILE_CATALOG_ERR_INCOMPLETE:
		say((whole ? tr("Version %1 is made again in %2, but %n thing(s) could not be set, each listed. Without being root, another's "
		                "ownership, devices and some attributes cannot be.",
		                nullptr, (int)m_on->result.unset)
		                     .arg(m_on->number)
		           : tr("%1 is made again as %2, but %n thing(s) could not be set, each listed. Without being root, another's "
		                "ownership, devices and some attributes cannot be.",
		                nullptr, (int)m_on->result.unset)
		                     .arg(part))
		            .arg(dir));
		break;
	case FZN_FILE_CATALOG_ERR_STOPPED:
		say(m_on->progress.checking ? tr("Stopped before anything was made.")
		                            : tr("Stopped. What was made so far is left in %1.").arg(dir));
		break;
	case FZN_FILE_CATALOG_ERR_TARGET:
		say(whole ? tr("%1 is not empty, so nothing was restored.").arg(dir)
		          : tr("%1 is there already, so nothing was restored.").arg(dir));
		break;
	default:
		say(tr("Nothing restored into %1: %2").arg(dir, QString::fromUtf8(fzn_file_catalog_err_str(m_on->err))));
		break;
	}
	shown_acts();
}

void fzn_catalog_view::end_scan()
{
	const QString tree = QString::fromUtf8(m_on->tree), dir = QString::fromUtf8(m_on->store_dir);
	const auto &r = m_on->made;
	QString missed;

	end_work({ tr("Path"), tr("Not read"), tr("Why") }, tr("What the new version could not read"));
	if (r.unread)
		missed = QLatin1Char(' ') + tr("%n thing(s) could not be read, each listed.", nullptr, (int)r.unread);
	switch (m_on->err) {
	case FZN_FILE_CATALOG_OK:
	case FZN_FILE_CATALOG_ERR_INCOMPLETE:
		/* LISTED once nothing is being read; what is shown below stays. */
		m_on->relist = r.number != 0;
		if (r.number == 1u)
			say(tr("Version 1 of %1 is made: %n path(s).", nullptr, (int)r.entries).arg(tree) + missed);
		else if (r.number)
			say(tr("Version %1 of %2 is made: %n path(s) changed since the one before.", nullptr, (int)r.changed)
			            .arg(r.number)
			            .arg(tree)
			    + missed);
		else
			say(tr("Nothing in %1 has changed since its newest version, so none was made.").arg(tree) + missed);
		break;
	case FZN_FILE_CATALOG_ERR_STOPPED:
		say(tr("Stopped. No version was made, and those there are as they were."));
		break;
	case FZN_FILE_CATALOG_ERR_BUSY:
		say(tr("No version was made: another is being made in %1 now.").arg(dir));
		break;
	case FZN_FILE_CATALOG_ERR_ROOT:
		say(tr("No version was made: %1 keeps those of another folder.").arg(dir));
		break;
	case FZN_FILE_CATALOG_ERR_EXPOSED:
		say(tr("No version was made: others could read or change %1. It must be a folder of yours alone.").arg(dir));
		break;
	case FZN_FILE_CATALOG_ERR_STORE:
		say(tr("No version was made: %1").arg(m_on->errnum ? QString::fromLocal8Bit(strerror(m_on->errnum))
		                                                    : QString::fromUtf8(fzn_file_catalog_err_str(m_on->err))));
		break;
	default:
		say(tr("No version was made: %1").arg(QString::fromUtf8(fzn_file_catalog_err_str(m_on->err))));
		break;
	}
	shown_acts();
}

/* THE READING UNDER WAY ends first, and with none the restore or the scan:
 * each has a Stop when both run, one after the other. */
void fzn_catalog_view::stop()
{
	if (m_on->reading) {
		m_on->read->cancel();
		m_progress->setVisible(m_on->working);
		m_stop->setVisible(m_on->working);
		shown_acts();
		return;
	}
	if (m_on->working) {
		m_on->stop_asked = true;
		log(making() ? tr("Stopping the version of %1.").arg(QString::fromUtf8(m_on->tree))
		             : tr("Stopping the restore into %1.").arg(QString::fromUtf8(m_on->target)));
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

	if (host < 0 || host >= m_on->hosts.size()) {
		say(tr("Choose the device that may copy them."));
		return false;
	}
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

	if (m_on->pulling)
		return false;
	if (host < 0 || host >= m_on->hosts.size()) {
		m_pull_status->setText(tr("Choose the device to copy them from."));
		return false;
	}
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
	follow_pull(m_on->hosts[host].name, of, to);
	m_pull_status->setText(tr("Asking %1 for its newest version of %2...").arg(m_on->pull_host, of));
	log(m_pull_status->text());
	return true;
}

void fzn_catalog_view::follow_pull(const QString &host, const QString &root, const QString &into)
{
	m_on->pulling = true;
	m_on->pull_root = root;
	m_on->pull_into = into;
	m_on->pull_host = host;
	m_pull->setEnabled(false);
	m_pull_stop->show();
	m_pull_stop->setEnabled(true);
	m_pull_timer->start();
}

/* A PULL THE NODE RUNS that this view did not ask for -- the command's, or
 * this view's before the window was closed -- followed as its own, sec 2135:
 * said, and stopped, from here. The node does not say from which host. */
void fzn_catalog_view::find_pull()
{
	fzn_rpc_catalog_pull_state_t st;

	if (m_on->pulling || fzn_rpc_catalog_pull_state(&m_rpc->c, &st) != FZN_RPC_OK || !st.root[0])
		return;
	if (st.stage != FZN_RPC_CATALOG_ASKING && st.stage != FZN_RPC_CATALOG_VERSION && st.stage != FZN_RPC_CATALOG_LISTING
	    && st.stage != FZN_RPC_CATALOG_PIECES)
		return;
	log(tr("A copy of %1 into %2 is already running.").arg(QString::fromUtf8(st.root), QString::fromUtf8(st.into)));
	follow_pull(tr("another device"), QString::fromUtf8(st.root), QString::fromUtf8(st.into));
	tick();
}

/* THIS PULL STOPPED, named to the node so that no other is: what came is
 * kept, and the same copy asked again goes on from it. */
bool fzn_catalog_view::stop_pull()
{
	if (!m_on->pulling)
		return false;
	log(tr("Stopping the copy of %1.").arg(m_on->pull_root));
	if (fzn_rpc_catalog_pull_stop(&m_rpc->c, m_on->pull_root.toUtf8().constData(), m_on->pull_into.toUtf8().constData())
	    != FZN_RPC_OK) {
		const QString why = QString::fromUtf8(fzn_gui_rpc_silent(m_rpc));

		/* OVER ALREADY, perhaps: where it stands says so. */
		tick();
		if (m_on->pulling) {
			m_pull_status->setText(tr("Not stopped: %1").arg(why));
			log(m_pull_status->text());
		}
		return false;
	}
	tick();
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
	if (st.stage == FZN_RPC_CATALOG_IDLE && !st.root[0]) {
		/* THE NODE WAS STARTED AGAIN and knows of no pull. */
		m_pull_status->setText(tr("The copy from %1 stopped: the node was started again. Asked again, it goes on from where it "
		                          "stopped.")
		                               .arg(m_on->pull_host));
		end_pull();
		return;
	}
	if (m_on->pull_root.toUtf8() != st.root || m_on->pull_into.toUtf8() != st.into)
		return; /* another's, or the node has not begun ours yet */
	switch (st.stage) {
	case FZN_RPC_CATALOG_IDLE:
	case FZN_RPC_CATALOG_ASKING:
		m_pull_status->setText(tr("Asking %1 for its newest version of %2...").arg(m_on->pull_host, m_on->pull_root));
		return;
	case FZN_RPC_CATALOG_VERSION:
	case FZN_RPC_CATALOG_LISTING:
		m_pull_status->setText(tr("Reading what version %1 from %2 holds...").arg(st.number).arg(m_on->pull_host));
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
	case FZN_RPC_CATALOG_STOPPED:
		m_pull_status->setText(tr("Stopped. What came of %1 is kept, and copying it again into %2 goes on from there.")
		                               .arg(m_on->pull_root, m_on->pull_into));
		break;
	}
	end_pull();
	if (st.stage != FZN_RPC_CATALOG_DONE)
		return;
	/* ITS VERSIONS SHOWN, unless a restore or a scan is at work in the store
	 * chosen: then it is only one more to choose. */
	if (!m_on->working) {
		set_store(m_on->pull_into);
	} else if (m_store->findData(m_on->pull_into) < 0) {
		m_on->extra << m_on->pull_into;
		m_store->addItem(m_on->pull_into, m_on->pull_into);
	}
}

void fzn_catalog_view::end_pull()
{
	log(m_pull_status->text());
	m_on->pulling = false;
	m_pull_timer->stop();
	m_pull->setEnabled(true);
	m_pull_stop->hide();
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
	fold_columns(event->size().width());
	place_detail();
}

void fzn_catalog_view::fold_columns(int wide)
{
	const bool narrow = fzn_phone_layout(wide);

	m_rows->setColumnWidth(0, m_rows->fontMetrics().averageCharWidth() * (narrow ? 16 : 32));
	if (m_on->mode == fzn_gui_catalog::PATHS)
		m_rows->setColumnHidden(3, narrow);
}
