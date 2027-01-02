/* The files the catalogue names, as a widget: gui/library_view.h, sec 1131. */
#include "library_view.h"
#include "compact.h"
#include "count_words.h"
#include "long_work.h"
#include "fetch_watch.h"
#include "metered_notice.h"

#include <algorithm>
#include <functional>
#include <memory>
#include "duplicates_page.h"
#include "space_view.h"
#include "span_words.h"
#include "plain_label.h"
#include "own_way.h"
#include "menu_exec.h"
#include "clock_words.h"
#include <qtkit/qtkit_announce.h>
#include <qtkit/qtkit_sheet.h>
#include "combo.h"
#include "size_words.h"
#include "keep_place.h"

#include <qtkit/qtkit_refill.h>
#include "notice_line.h"
#include "phone_layout.h"
#include "open_way.h"
#include "staged_file.h"

#include "rpc_ask.h"
#include "tab_as_read.h"

/* A FINDER'S KEYS INTO ITS LIST, sec 1975. */
#include <qtkit/qtkit_list.h>
#include <qtkit/qtkit_wrapping_check.h>

extern "C" {
#include "../local/rpc_encoding.h"
}

#include <QThread>
#include <QCoreApplication>
#include <QByteArray>
#include <QComboBox>
#include <QLineEdit>
#include <QFileDialog>
#include <QMenu>
#include <QCheckBox>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QFile>
#include <QFileInfo>
#include <QLabel>
#include <QMimeDatabase>
#include <QResizeEvent>
#include <QStandardPaths>
#include <QTemporaryFile>
#include <QTemporaryDir>
#include <QDateTime>
#include <QDir>
#include <QDirIterator>
#include <QElapsedTimer>
#include <QTimer>
#include <QPushButton>
#include <QTableWidget>
#include <QVBoxLayout>

#include <stdlib.h>
#include <string.h>

/* A ROW'S ITEM carries the file's root, to ask for it by. */
#define ROLE_ROOT (Qt::UserRole)
#define ROLE_HERE (Qt::UserRole + 1)
#define ROLE_ARRIVING (Qt::UserRole + 2)
/* ON HOW MANY DEVICES (sec 2205). */
#define ROLE_HOLDERS (Qt::UserRole + 3)
#define ROLE_SIZE (Qt::UserRole + 4)

static QString failed_words(const fzn_gui_rpc *r)
{
	return QString::fromUtf8(fzn_gui_rpc_silent(r));
}

/* A LENGTH, for a file that plays: minutes and seconds; nothing otherwise. */
static QString length_words(uint64_t ms)
{
	if (!ms)
		return QString();
	return fzn_clock_words(ms / 1000u);
}

static QString words(const char *text, size_t len)
{
	char shown[4u * 256u + 1u];
	fzn_rpc_tty_escape(text, len, shown, sizeof shown);
	return QString::fromUtf8(shown);
}

fzn_library_view::fzn_library_view(fzn_notebook_view_ask_t ask, void *ask_ctx, QWidget *parent)
    : QWidget(parent), m_rpc(new fzn_gui_rpc), m_since(new fzn_rpc_since())
{
	/* TOLD WHEN A HOST PINS THE LAYOUT, sec 1580. */
	fzn_phone_layout_watch(this);
	fzn_gui_rpc_init(m_rpc, ask, ask_ctx);

	m_table = new QTableWidget(0, 5, this);
	m_table->setHorizontalHeaderLabels(
	        { tr("File"), tr("Kind"), tr("Size"), tr("Length"), tr("Where") });
	m_table->horizontalHeader()->setStretchLastSection(true);
	/* NO ROW NUMBERS, which say nothing and take a phone's room (sec 1705). */
	m_table->verticalHeader()->hide();
	m_table->setSelectionBehavior(QAbstractItemView::SelectRows);
	m_table->setSelectionMode(QAbstractItemView::SingleSelection);
	m_table->setEditTriggers(QAbstractItemView::NoEditTriggers);
	m_table->setAccessibleName(tr("The library's files"));
	/* FINDING A FILE, sec 1207: by a word of its name or kind, and by kind.
	 * The chooser no wider than eight letters, so the row fits 320 px. */
	m_find = new QLineEdit(this);
	m_find->setPlaceholderText(tr("Find a file"));
	m_find->setAccessibleName(tr("Find a file by its name or kind"));
	m_find->setClearButtonEnabled(true);
	qtkit_name_clear_button(m_find);
	m_kind = new fzn_combo_box(this);
	m_kind->setAccessibleName(tr("Show one kind of file"));
	m_kind->setSizeAdjustPolicy(QComboBox::AdjustToMinimumContentsLengthWithIcon);
	m_kind->setMinimumContentsLength(8);
	m_kind->addItem(tr("Every kind"), QString());
	m_fetch = new QPushButton(tr("Get the file"), this);
	m_play_button = new QPushButton(tr("Play"), this);
	m_share = new QPushButton(tr("Share..."), this);
	m_save = new QPushButton(tr("Save..."), this);
	m_add = new QPushButton(tr("Add..."), this);
	m_add->setToolTip(tr("Add files from this machine to the library"));
	m_verify = new QPushButton(tr("Verify"), this);
	/* OPENED BY ANOTHER PROGRAM, sec 1991: a copy, got first where it is
	 * not here. */
	m_open = new QPushButton(fzn_open_words(FZN_OPEN_VIEW), this);
	m_open->setToolTip(tr("Open a copy of the file in another program"));
	m_open_look = new QTimer(this);
	m_open_look->setInterval(FZN_LIBRARY_OPEN_LOOK_MS);
	connect(m_open_look, &QTimer::timeout, [this]() { open_landed(); });
	m_remove = new QPushButton(tr("Remove"), this);
	m_refresh = new QPushButton(tr("Refresh"), this);
	m_status = fzn_plain_label(this);
	m_status->setWordWrap(true);
	/* HEARD TOO, sec 2450, by who cannot see it change. */
	qtkit_announce_changes(m_status);
	m_detail = fzn_plain_label(this);
	m_detail->setWordWrap(true);
	m_confirm = new fzn_notice_line(this);
	m_duplicates = new fzn_duplicates_page(m_rpc, this, m_confirm);
	/* A PAGE OF THIS VIEW here, whose margin it has; a window's elsewhere. */
	fzn_no_margins(m_duplicates->layout());
	m_all = new QPushButton(tr("All shown..."), this);
	m_all->setToolTip(tr("Get, share or remove every file shown at once"));
	connect(m_all, &QPushButton::clicked, [this]() { choose_all(); });
	m_keeps = new qtkit_wrapping_check(tr("This device keeps copies"), this);
	m_keeps->setToolTip(tr("Which of the library's files this device fetches and keeps a copy of by itself"));
	m_keep_panel = new QWidget(this);
	{
		static const char *const words[4] = { QT_TR_NOOP("Music"), QT_TR_NOOP("Video"), QT_TR_NOOP("Photos"),
			                              QT_TR_NOOP("Everything") };
		auto *both = new QVBoxLayout(m_keep_panel);
		fzn_no_margins(both);
		auto *ticks = new QHBoxLayout;
		both->addLayout(ticks);

		for (int k = 0; k < 4; k++) {
			m_keep[k] = new qtkit_wrapping_check(tr(words[k]), m_keep_panel);
			ticks->addWidget(m_keep[k]);
			connect(m_keep[k], &QCheckBox::toggled, [this, k](bool) { write_keep(k); });
		}
		m_keep[0]->setToolTip(tr("Every tune, with its lyrics, tracklist and beatmap"));
		m_keep[3]->setToolTip(tr("Every file of the library"));
		ticks->addStretch(1);
		m_keep_weigh = fzn_plain_label(m_keep_panel);
		m_keep_weigh->setWordWrap(true);
		m_keep_weigh->hide();
		both->addWidget(m_keep_weigh);
	}
	m_keep_panel->hide();
	connect(m_keeps, &QCheckBox::toggled, [this](bool on) {
		m_keep_panel->setVisible(on);
		if (on)
			weigh_keep();
	});
	m_duplicates->hide();
	m_space = new fzn_space_view(m_rpc, this);
	m_space->hide();

	auto *row = new QHBoxLayout;
	row->addWidget(m_play_button);
	row->addWidget(m_fetch);
	row->addWidget(m_refresh);
	row->addStretch(1);
	/* TWO ROWS MORE, two buttons each: four in one row made the view 360 px,
	 * past a 320 px cover screen. */
	auto *more = new QHBoxLayout;
	more->addWidget(m_add);
	more->addWidget(m_share);
	more->addWidget(m_save);
	more->addStretch(1);
	auto *care = new QHBoxLayout;
	care->addWidget(m_open);
	care->addWidget(m_verify);
	care->addWidget(m_remove);
	care->addStretch(1);
	auto *find = new QHBoxLayout;
	find->addWidget(m_find, 1);
	find->addWidget(m_kind);
	auto *col = m_col = new QVBoxLayout(this);
	col->addLayout(find);
	m_waits = new fzn_metered_line(&m_rpc->c, this);
	col->addWidget(m_waits);
	col->addWidget(m_table, 1);
	col->addWidget(m_duplicates, 1);
	col->addWidget(m_space, 1);
	col->addLayout(row);
	col->addLayout(more);
	col->addLayout(care);
	auto *whole = new QHBoxLayout;
	whole->addWidget(m_keeps, 1);
	whole->addWidget(m_all);
	col->addLayout(whole);
	col->addWidget(m_keep_panel);
	col->addWidget(m_confirm);
	col->addWidget(m_detail);
	/* LONG WORK'S STOP, beside what it says (sec 1710): shown while it runs. */
	m_work = new fzn_long_work(this);
	/* WHAT CAME OF A FILE ASKED FOR, sec 2205. How far passes by, so it takes the place of
	 * its own words alone. */
	m_fetching = new fzn_fetch_watch(this, &m_rpc->c, [this](fzn_fetch_watch::kind k, const QString &line) {
		if (k == fzn_fetch_watch::FAR && m_status->text() != m_fetching_said && !m_status->text().isEmpty())
			return;
		if (k == fzn_fetch_watch::ARRIVED)
			(void)refresh();
		if (k == fzn_fetch_watch::FAR)
			m_status->setText(line);
		else
			say(line);
		m_fetching_said = line;
	});
	m_stop = new QPushButton(tr("Stop"), this);
	m_stop->hide();
	connect(m_stop, &QPushButton::clicked, [this]() { stop(); });
	auto *said = new QHBoxLayout;
	said->addWidget(m_status, 1);
	said->addWidget(m_stop);
	col->addLayout(said);

	connect(m_table, &QTableWidget::currentCellChanged,
	        [this](int r, int, int, int) { select(r); });
	/* A SCREEN READER CHOOSES TOO, sec 1423: its double tap only selects. */
	qtkit_choose_by_screen_reader(m_table, nullptr);
	connect(m_fetch, &QPushButton::clicked, [this]() { fetch(); });
	connect(m_play_button, &QPushButton::clicked, [this]() { play(); });
	connect(m_verify, &QPushButton::clicked, [this]() { verify(); });
	connect(m_open, &QPushButton::clicked, [this]() { open_file(FZN_OPEN_VIEW); });
	connect(m_remove, &QPushButton::clicked, [this]() { ask_remove(); });
	connect(m_add, &QPushButton::clicked, [this]() {
		QMenu menu;

		menu.addAction(tr("Files..."))->setData(1);
		menu.addAction(tr("A folder and all in it..."))->setData(2);
		const QAction *a = fzn_menu_exec(&menu, m_add, m_add->mapToGlobal(QPoint(0, m_add->height())));
		if (!a)
			return;
		if (a->data().toInt() == 2) {
			const QString dir = QFileDialog::getExistingDirectory(this, tr("Add a folder to the library"));
			if (!dir.isEmpty())
				add_folder(dir);
			return;
		}
		const QStringList paths = QFileDialog::getOpenFileNames(this, tr("Add to the library"));
		if (!paths.isEmpty())
			add_files(paths);
	});
	/* THE FILE CHOSEN WHEN SAVE WAS PRESSED, sec 2025: read after the dialog,
	 * the choice a poll or a playing album moved meanwhile was saved. */
	connect(m_save, &QPushButton::clicked, [this]() {
		const QByteArray root = chosen_root();
		const QString name = chosen_name();
		const QString path = QFileDialog::getSaveFileName(this, tr("Save the file"), name);
		if (!path.isEmpty() && chosen_again(root, name))
			save_to(path);
	});
	/* SHARE: every contact, each contact and group by name, and each share
	 * there is to take back. */
	connect(m_share, &QPushButton::clicked, [this]() {
		QMenu menu;

		/* THE FILE CHOSEN WHEN SHARE WAS PRESSED, sec 2025, as Save's. */
		const QByteArray root = chosen_root();
		const QString name = chosen_name();

		/* ANOTHER PROGRAM, through the host's share sheet (sec 1991), where
		 * the host gave a way: the person's contacts are below it. */
		if (fzn_can_open_file(FZN_OPEN_SHARE))
			menu.addAction(fzn_open_words(FZN_OPEN_SHARE))->setData(QStringLiteral("!app"));
		add_receivers(&menu);
		if (!m_shares.isEmpty()) {
			menu.addSeparator();
			for (const QString &s : m_shares)
				menu.addAction(tr("No longer with %1").arg(QString(s).replace(QLatin1Char('&'), QStringLiteral("&&"))))->setData(QStringLiteral("-") + s);
		}
		QAction *a = fzn_menu_exec(&menu, m_share, m_share->mapToGlobal(QPoint(0, m_share->height())));
		if (!a || !chosen_again(root, name))
			return;
		const QString to = a->data().toString();
		if (to == QLatin1String("!app"))
			open_file(FZN_OPEN_SHARE);
		else if (to.startsWith(QLatin1Char('-')))
			unshare(to.mid(1) == tr("every contact") ? QString() : to.mid(1));
		else
			ask_share(to);
	});
	connect(m_refresh, &QPushButton::clicked, [this]() { refresh(); });
	connect(m_find, &QLineEdit::textChanged, [this](const QString &) { apply_filter(); });
	/* Down only: a row of the library is chosen, not opened, and its acts
	 * are the buttons under it. */
	qtkit_find_by_keys(m_find, m_table);
	connect(m_kind, QOverload<int>::of(&QComboBox::currentIndexChanged), [this](int) {
		/* WHICH DEVICE, sec 2215, is offered while one looks at those that one alone has. */
		if (m_kind->currentData().toString().startsWith(QLatin1String("alone:")) == m_sole_order.isEmpty())
			fill_kinds();
		apply_filter();
	});
	select(-1);
	fzn_tab_as_read(this);
}

/* FILES TAKEN IN WHILE THE PERSON GOES ON, sec 1710: a file after another,
 * each a few short steps -- its copy staged a chunk at a time where a
 * phone's picker gave it, its put begun, asked after until done, then
 * catalogued -- run from the event loop. */
struct add_job {
	QStringList paths;
	int at = 0, added = 0, phase = 0, failed = 0;
	QString failed_name, why; /* the first that failed */
	QElapsedTimer begun;
	QString name, kind;
	QFile *from = nullptr;
	QTemporaryFile *staged = nullptr;
	uint64_t id = 0;
	fzn_rpc_blob_add_resp_t stored;

	void let_go()
	{
		delete from;
		from = nullptr;
		delete staged;
		staged = nullptr;
	}
	~add_job() { let_go(); }
};

fzn_library_view::~fzn_library_view()
{
	delete m_adding;
	delete m_copies;
	delete m_since;
	delete m_rpc;
}

/* The staged copy taken a chunk a step: 4 MiB, some milliseconds. */
#define ADD_COPY_CHUNK (4 << 20)

int fzn_library_view::add_files(const QStringList &paths)
{
	fzn_rpc_library_add_req_t entry;

	if (paths.isEmpty())
		return 0;
	if (m_work->running()) {
		say(tr("Other work runs here; wait for it, or stop it."));
		return 0;
	}
	/* A NAME TOO LONG FOR THE CATALOGUE is refused before anything is
	 * stored, not cut short silently (sec 1493). ITS BEGINNING AND END, not
	 * all of it: one word no line can wrap (sec 1705's pass). */
	for (const QString &path : paths) {
		const QString name = QFileInfo(path).fileName();
		if ((size_t)name.toUtf8().size() >= sizeof(entry.name)) {
			say(tr("%1 was not added: its name is longer than the library keeps, %2 bytes.")
			            .arg(name.size() > 40 ? name.left(24) + QStringLiteral("...") + name.right(12) : name)
			            .arg(sizeof(entry.name) - 1));
			return 0;
		}
	}
	delete m_adding;
	m_adding = new add_job;
	m_adding->paths = paths;
	m_stop->setText(tr("Stop adding"));
	m_stop->show();
	m_work->start([this]() { return add_step(); }, [this]() { add_cancelled(); });
	return (int)paths.size();
}

int fzn_library_view::add_folder(const QString &dir)
{
	QStringList paths;
	QDirIterator each(dir, QDir::Files | QDir::NoSymLinks, QDirIterator::Subdirectories);

	while (each.hasNext())
		paths << each.next();
	paths.sort();
	if (paths.isEmpty())
		say(tr("No file could be read in %1.").arg(QDir::toNativeSeparators(dir)));
	return add_files(paths);
}

int fzn_library_view::add_step()
{
	add_job *j = m_adding;
	fzn_rpc_blob_add_progress_t p;
	fzn_rpc_library_add_req_t entry;

	/* ENDED: what was added said, and what was not. ONE THAT FAILS IS PASSED OVER, sec 2205,
	 * and the rest go on: with a file of hundreds that could not be read the others were left
	 * out, and nothing said that they were. A node that does not answer ends it. */
	auto end = [this, j](const QString &why) {
		if (!why.isEmpty()) {
			if (!j->failed++) {
				j->failed_name = j->name;
				j->why = why;
			}
			j->let_go();
			j->at++;
			j->phase = 0;
			if (m_rpc->c.answered && j->at < j->paths.size())
				return (int)FZN_WORK_MORE;
		}
		const int added = j->added, left = (int)j->paths.size() - j->at;
		QStringList line;

		m_stop->hide();
		if (added)
			refresh();
		if (added || !j->failed)
			line << tr("Added %1 to the library.").arg(fzn_count_words(added, "file", "files"));
		if (j->failed)
			line << tr("%1 was not added: %2").arg(fzn_own_way(j->failed_name), j->why);
		if (j->failed > 1)
			line << tr("Nor were %n more.", nullptr, j->failed - 1);
		if (left > 0)
			line << tr("%n are left.", nullptr, left);
		say(line.join(QLatin1Char(' ')));
		return (int)FZN_WORK_DONE;
	};
	switch (j->phase) {
	case 0: { /* THE NEXT FILE, or the end. */
		if (j->at >= j->paths.size())
			return end(QString());
		const QString path = j->paths[j->at];
		/* A PHONE'S PICKER GIVES content://, which the node cannot open:
		 * copied first to a private file in this app's cache, which goes
		 * once the node has stored it (sec 1493). */
		const bool picked = path.startsWith(QLatin1String("content:"));
		QMimeDatabase kinds;
		j->name = qtkit_picked_name(path);
		j->kind = picked ? kinds.mimeTypeForFile(j->name, QMimeDatabase::MatchExtension).name()
		                 : kinds.mimeTypeForFile(path).name();
		j->let_go();
		if (!picked) {
			j->phase = 2;
			return FZN_WORK_MORE;
		}
		j->from = new QFile(path);
		j->staged = new QTemporaryFile(QStandardPaths::writableLocation(QStandardPaths::CacheLocation)
		                               + QStringLiteral("/library-add-XXXXXX"));
		if (!fzn_open_picked(*j->from, QIODevice::ReadOnly) || !j->staged->open())
			return end(tr("it could not be read."));
		j->phase = 1;
		return FZN_WORK_MORE;
	}
	case 1: { /* THE STAGED COPY, a chunk a step. */
		const QByteArray chunk = j->from->read(ADD_COPY_CHUNK);
		if (!chunk.isEmpty() && j->staged->write(chunk) != chunk.size())
			return end(tr("its copy could not be written."));
		if (!j->from->atEnd() && !chunk.isEmpty()) {
			m_status->setText(tr("Adding %1: copying, %2...").arg(fzn_own_way(j->name), fzn_size_words((uint64_t)j->staged->size())));
			return FZN_WORK_MORE;
		}
		j->staged->flush();
		j->phase = 2;
		return FZN_WORK_MORE;
	}
	case 2: { /* BEGUN in the node's queue -- or, a node without one, put. */
		const QByteArray at = (j->staged ? j->staged->fileName() : j->paths[j->at]).toUtf8();
		if (fzn_rpc_blob_add_begin(&m_rpc->c, at.constData(), (size_t)at.size(), FZN_RPC_BLOB_TIER_PRIVATE, &j->id)
		    != FZN_RPC_OK) {
			if (fzn_rpc_blob_add(&m_rpc->c, at.constData(), (size_t)at.size(), FZN_RPC_BLOB_TIER_PRIVATE, &j->stored)
			    != FZN_RPC_OK)
				return end(QString::fromUtf8(fzn_gui_rpc_silent(m_rpc)));
			j->phase = 4;
			return FZN_WORK_MORE;
		}
		j->phase = 3;
		j->begun.start();
		return FZN_WORK_MORE;
	}
	case 3: /* ASKED AFTER until done, its place or how far said. */
		if (fzn_rpc_blob_add_poll(&m_rpc->c, j->id, &p) != FZN_RPC_OK)
			return end(QString::fromUtf8(fzn_gui_rpc_silent(m_rpc)));
		if (p.state == FZN_RPC_BLOB_ADD_DONE) {
			j->stored = p.added;
			j->phase = 4;
			return FZN_WORK_MORE;
		}
		if (p.state == FZN_RPC_BLOB_ADD_FAILED)
			return end(QString::fromUtf8(p.why));
		if (p.state != FZN_RPC_BLOB_ADD_RUNNING && p.state != FZN_RPC_BLOB_ADD_QUEUED)
			return end(tr("the node let it go before it was added"));
		/* WAITING ITS TURN behind another add, sec 1709: its place said. */
		if (p.state == FZN_RPC_BLOB_ADD_QUEUED)
			m_status->setText(tr("Adding %1: waiting, %2 in line...").arg(fzn_own_way(j->name)).arg(p.place));
		else
			m_status->setText(tr("Adding %1: %2%...").arg(fzn_own_way(j->name)).arg(p.total ? p.done * 100u / p.total : 0u));
		/* A SMALL ONE IS IN WITHIN MILLISECONDS, sec 2205: each photograph waited a tenth of
		 * a second to be asked after. */
		return j->begun.elapsed() < FZN_WORK_WAIT_MS ? FZN_WORK_MORE : FZN_WORK_WAIT;
	default: { /* CATALOGUED by its name and kind, and on to the next. */
		const QByteArray name = j->name.toUtf8();
		memset(&entry, 0, sizeof(entry));
		memcpy(entry.root, j->stored.root, sizeof(entry.root));
		memcpy(entry.content_key, j->stored.key, sizeof(entry.content_key));
		entry.size = j->stored.byte_len;
		entry.name_len = (size_t)name.size();
		memcpy(entry.name, name.constData(), entry.name_len);
		/* THE SYSTEM'S NAME FOR ITS KIND, where it has one past "a run of
		 * bytes": the music and photo catalogues sort by it. */
		if (j->kind != QStringLiteral("application/octet-stream") && j->kind.size() < (int)sizeof(entry.kind)) {
			entry.kind_len = (size_t)j->kind.toLatin1().size();
			memcpy(entry.kind, j->kind.toLatin1().constData(), entry.kind_len);
		}
		if (fzn_rpc_library_add(&m_rpc->c, &entry) != FZN_RPC_OK)
			return end(tr("it is stored, and not in the catalogue: %1").arg(QString::fromUtf8(fzn_gui_rpc_silent(m_rpc))));
		j->added++;
		j->at++;
		j->phase = 0;
		j->let_go();
		return FZN_WORK_MORE;
	}
	}
}

/* STOPPED: a put running in the node cancelled there, the staged copy let
 * go, and what was added before said. */
void fzn_library_view::add_cancelled()
{
	add_job *j = m_adding;

	if (j->phase == 3)
		(void)fzn_rpc_blob_add_cancel(&m_rpc->c, j->id);
	j->let_go();
	m_stop->hide();
	if (j->added)
		refresh();
	say(tr("Stopped adding %1; %2 added before it.").arg(fzn_own_way(j->name), fzn_count_words(j->added, "file", "files")));
}

bool fzn_library_view::working() const { return m_work->running(); }

void fzn_library_view::stop() { m_work->cancel(); }

/* THE DUPLICATES, sec 1704, a page at a time; none where the node has
 * none, or answers as one from before. */
struct duplicates_read {
	QHash<QByteArray, QByteArray> *trump_of;
	QHash<QByteArray, QString> *found_by;
};

static int one_group(void *ctx, const char *how, const uint8_t (*roots)[FZN_RPC_BLOB_HASH_LEN], size_t n)
{
	struct duplicates_read *d = (struct duplicates_read *)ctx;
	const QByteArray trump((const char *)roots[0], FZN_RPC_BLOB_HASH_LEN);

	for (size_t i = 0; i < n; i++) {
		const QByteArray root((const char *)roots[i], FZN_RPC_BLOB_HASH_LEN);

		d->trump_of->insert(root, trump);
		d->found_by->insert(root, QString::fromLatin1(how));
	}
	return 1;
}

int fzn_library_view::read_duplicates()
{
	struct duplicates_read d = { &m_trump_of, &m_found_by };
	size_t from = 0, total = 0;

	m_trump_of.clear();
	m_found_by.clear();
	do {
		size_t next = 0;

		if (fzn_rpc_library_duplicates(&m_rpc->c, from, &total, &next, one_group, &d) != FZN_RPC_OK)
			return from ? (int)total : -1;
		if (next <= from)
			break;
		from = next;
	} while (from < total);
	return (int)total;
}

/* A KIND AS THE CHOOSER SAYS IT where the files say none, or a family of them. */
static QString kind_words(const QString &kind)
{
	if (kind == QLatin1String("alone:"))
		return fzn_library_view::tr("On one device or none");
	if (kind.startsWith(QLatin1String("alone:")))
		return fzn_library_view::tr("On that device alone");
	if (kind == QLatin1String("duplicates:"))
		return fzn_library_view::tr("Duplicates");
	if (kind == QLatin1String("space:"))
		return fzn_library_view::tr("What takes space here");
	if (!kind.endsWith(QLatin1String("/*")))
		return kind;
	const QString f = kind.chopped(2);
	return f == QLatin1String("audio")   ? fzn_library_view::tr("Every audio kind")
	       : f == QLatin1String("video") ? fzn_library_view::tr("Every video kind")
	       : f == QLatin1String("image") ? fzn_library_view::tr("Every picture kind")
	                                     : fzn_library_view::tr("Every %1 kind").arg(f);
}

void fzn_library_view::answer_binary(int (*answer)(void *ctx, const uint8_t *msg, size_t len, uint8_t *reply,
                                                   size_t reply_cap, size_t *reply_len),
                                     void *ctx)
{
	m_rpc->c.binary_answer = answer;
	m_rpc->c.binary_ctx = ctx;
}

/* ONE FILE'S ROW, made or changed: its cells written where they say other than they did. */
void fzn_library_view::set_row(int r, const void *entry, bool counted)
{
	const fzn_rpc_library_list_entry_t *e = (const fzn_rpc_library_list_entry_t *)entry;
	/* HERE IS THE BYTES ON THIS HOST; the others are claims. */
	const unsigned others = e->holders - (e->held_here && e->holders ? 1u : 0u);
	const QString kind = words(e->kind, e->kind_len);
	QString where = e->arriving_permille
	                        ? tr("arriving, %1%").arg(e->arriving_permille / 10u)
	                : e->held_here ? (others ? tr("here, and on %1").arg(fzn_count_words(others, "other host", "other hosts"))
	                                         : tr("here"))
	                               : others ? tr("on %1").arg(fzn_count_words(others, "host", "hosts"))
	                                        : tr("nowhere seen");
	if (e->arriving_permille && others)
		where += tr(", from %1").arg(fzn_count_words(others, "host", "hosts"));
	/* A SIZE ONLY WHERE ONE IS KNOWN: the catalogue names none, and a
	 * file not held here has no bytes here to measure. */
	const QString said[5] = { words(e->name, e->name_len), kind, e->size ? fzn_size_words(e->size) : QString(),
		                  length_words(e->duration_ms), where };
	QTableWidgetItem *first = m_table->item(r, 0);

	if (first && counted) {
		m_alone -= first->data(ROLE_HOLDERS).toUInt() == 1u;
		m_nowhere -= first->data(ROLE_HOLDERS).toUInt() == 0u;
		if (!--m_kinds[m_table->item(r, 1)->text()])
			m_kinds.remove(m_table->item(r, 1)->text());
	}
	m_alone += e->holders == 1u;
	m_nowhere += e->holders == 0u;
	m_kinds[kind]++;
	/* FILLED BEFORE IT IS SHOWN: each thing said to a cell in the table is told
	 * to every header and view, a quarter of the filling of a large library. */
	QTableWidgetItem *cell = first ? first : new QTableWidgetItem;
	const auto keep = [cell](int role, const QVariant &v) {
		if (cell->data(role) != v)
			cell->setData(role, v);
	};
	keep(ROLE_ROOT, QByteArray((const char *)e->root, 32));
	keep(ROLE_HERE, (bool)e->held_here);
	keep(ROLE_ARRIVING, e->arriving_permille != 0);
	keep(ROLE_HOLDERS, (unsigned)e->holders);
	keep(ROLE_SIZE, (qulonglong)e->size);
	for (int c = 0; c < 5; c++) {
		QTableWidgetItem *at = c ? m_table->item(r, c) : cell;

		if (!at)
			at = new QTableWidgetItem;
		if (at->text() != said[c])
			at->setText(said[c]);
		if (!first)
			m_table->setItem(r, c, at);
	}
}

/* WHAT CHANGED SINCE THE LAST ONE, sec 2206: each refresh asked for all of a
 * library, 20,000 rows, and made each again, a second or two of the window
 * -- which a host may do every two seconds. */
bool fzn_library_view::refresh()
{
	fzn_rpc_library_list_all_t all;
	fzn_rpc_gone_t gone;
	fzn_keep_answer answer(m_status);

	memset(&all, 0, sizeof all);
	memset(&gone, 0, sizeof gone);
	if (fzn_rpc_library_since(&m_rpc->c, m_since, &all, &gone) != FZN_RPC_OK) {
		m_status->setText(failed_words(m_rpc));
		fzn_keep_answer::said(m_status);
		m_refresh_failed = true;
		fzn_rpc_library_list_release(&all);
		fzn_rpc_gone_release(&gone);
		return m_rpc->c.answered;
	}
	const bool whole = m_since->whole != 0;
	QList<int> out, changed;
	for (size_t i = 0; !whole && i < gone.count; i++) {
		const int r = m_row_of.value(QByteArray((const char *)gone.roots[i], 32), -1);

		if (r >= 0)
			out << r;
	}
	fzn_rpc_gone_release(&gone);
	const bool second = fzn_gui_siblings_any(&m_rpc->c);
	/* WHAT WAITS FOR WI-FI, sec 2400, of one device no less than of several: a contact's file waits too. */
	m_waits->refresh();
	const bool regrouped = m_since->every || m_since->groups != m_groups_at || whole;
	if (!whole && !all.count && out.isEmpty() && !regrouped && second == m_second && !m_refresh_failed) {
		/* AS IT WAS: only the file chosen, whose shares no list says, and the
		 * page of duplicates, which has work of its own to show. */
		fzn_rpc_library_list_release(&all);
		read_keep();
		select(m_table->selectionModel()->hasSelection() ? m_table->currentRow() : -1);
		if (!m_duplicates->isHidden())
			(void)m_duplicates->refresh();
		return true;
	}
	m_refresh_failed = false;
	m_second = second;
	/* THE PERSON'S PLACE AND THEIR LAST ANSWER, kept across the refill
	 * (sec 1225). */
	fzn_keep_place place(m_table, 0, ROLE_ROOT);
	if (whole) {
		m_table->setRowCount((int)all.count);
		m_row_of.clear();
		m_row_of.reserve((qsizetype)all.count);
		m_kinds.clear();
		m_alone = m_nowhere = m_shown = 0;
	}
	/* FROM THE LAST ROW UP, so the ones still to go stay where they were found. */
	std::sort(out.begin(), out.end(), std::greater<int>());
	for (const int r : out) {
		m_alone -= m_table->item(r, 0)->data(ROLE_HOLDERS).toUInt() == 1u;
		m_nowhere -= m_table->item(r, 0)->data(ROLE_HOLDERS).toUInt() == 0u;
		if (!--m_kinds[m_table->item(r, 1)->text()])
			m_kinds.remove(m_table->item(r, 1)->text());
		m_shown -= !m_table->isRowHidden(r);
		m_row_of.remove(m_table->item(r, 0)->data(ROLE_ROOT).toByteArray());
		m_table->removeRow(r);
	}
	for (int r = out.isEmpty() ? m_table->rowCount() : out.last(); r < m_table->rowCount(); r++)
		m_row_of.insert(m_table->item(r, 0)->data(ROLE_ROOT).toByteArray(), r);
	{
		int next = whole ? 0 : m_table->rowCount();
		int fresh = 0;

		for (size_t i = 0; !whole && i < all.count; i++)
			fresh += !m_row_of.contains(QByteArray((const char *)all.entries[i].root, 32));
		if (fresh)
			m_table->setRowCount(next + fresh);
		for (size_t i = 0; i < all.count; i++) {
			const QByteArray root((const char *)all.entries[i].root, 32);
			int r = whole ? -1 : m_row_of.value(root, -1);
			const bool counted = r >= 0;

			if (r < 0) {
				m_row_of.insert(root, r = next++);
				m_shown++;
			}
			set_row(r, &all.entries[i], counted);
			changed << r;
		}
	}
	const size_t files = (size_t)m_table->rowCount(), alone = m_alone, nowhere = m_nowhere;
	m_status->setText(files ? QString() : tr("The library is empty."));
	/* IS EVERYTHING SAFE, sec 2205: said while nothing else is, to a person with a second
	 * device it could be on. */
	m_safe.clear();
	if (files && second) {
		if (alone)
			m_safe = tr("%1 of %2 files are on one device alone.").arg(alone).arg(files);
		if (nowhere)
			m_safe += (alone ? QStringLiteral(" ") : QString())
			          + tr("%1 of %2 files are on no device of yours.").arg(nowhere).arg(files);
		if (!alone && !nowhere)
			m_safe = tr("Every file is on two devices or more.");
	}
	m_filter_said.clear();
	fzn_rpc_library_list_release(&all);
	if (regrouped) {
		m_groups = read_duplicates();
		m_groups_at = m_since->groups;
	}
	read_keep();
	fill_kinds();
	select(place.restore());
	apply_filter(whole || regrouped ? nullptr : &changed);
	answer.restore();
	return true;
}

/* THE KINDS THE FILES HAVE NOW, the one chosen kept while a file has it. */
void fzn_library_view::fill_kinds()
{
	const QString chosen = m_kind->currentData().toString();
	QStringList found = m_kinds.keys();

	found.removeAll(QString());
	found.sort();
	QList<qtkit_combo_item> kinds;
	const auto add_kind = [&kinds](const QString &said, const QString &data) {
		qtkit_combo_item k;

		k.text = said;
		k.data = data;
		kinds << k;
	};
	const size_t alone = m_alone, nowhere = m_nowhere;
	add_kind(tr("Every kind"), QString());
	if (alone + nowhere && !m_safe.isEmpty())
		add_kind(tr("On one device or none (%1)").arg(alone + nowhere), QStringLiteral("alone:"));
	/* AND WHICH ONE, sec 2215, once a person looks at those: the disk that fails, the laptop to
	 * be sold. Asked then alone, as it is a walk of all that is held. */
	read_sole(chosen);
	for (const QByteArray &host : m_sole_order)
		add_kind(tr("On %1 alone (%2)").arg(m_sole_names.value(host)).arg(m_sole_files.value(host)),
		         QStringLiteral("alone:") + QString::fromLatin1(host));
	/* THE DUPLICATES, sec 1704: the same picture, tune or video held as
	 * other bytes -- their page, its progress and its choices -- offered
	 * wherever the node looks for them, found or not. */
	if (m_groups >= 0)
		add_kind(m_groups ? tr("Duplicates (%1)").arg(m_groups) : tr("Duplicates"), QStringLiteral("duplicates:"));
	/* EVERY KIND OF A FAMILY, "audio/" and a star (sec 1493): a library holds
	 * audio/mpeg, audio/flac and audio/ogg, and a person wants music. */
	{
		QStringList families;
		for (const QString &k : found) {
			const QString family = k.section(QLatin1Char('/'), 0, 0);
			if (k.contains(QLatin1Char('/')) && !families.contains(family))
				families << family;
		}
		for (const QString &f : families)
			add_kind(kind_words(f + QStringLiteral("/*")), f + QStringLiteral("/*"));
	}
	for (const QString &k : found)
		add_kind(k, k);
	/* THE KIND CHOSEN STAYS CHOSEN when its last file is gone, sec 2205: it fell to
	 * every kind unsaid. And the chooser's open list is not filled under a finger. */
	const auto has = [&kinds](const QString &data) {
		for (const qtkit_combo_item &k : kinds)
			if (k.data.toString() == data)
				return true;
		return false;
	};
	if (!has(chosen) && chosen != QLatin1String("space:"))
		add_kind(kind_words(chosen), chosen);
	/* NOT OF THE LIBRARY ALONE, sec 2301, so last: all this device keeps, and the files of
	 * conversations let go of. */
	add_kind(kind_words(QStringLiteral("space:")), QStringLiteral("space:"));
	(void)qtkit_fill_combo(m_kind, kinds);
}

/* WHICH DEVICE ALONE HAS EACH FILE that one alone has, sec 2215, while `chosen` is of those; and
 * forgotten once it is not. The device with the most of them first. */
void fzn_library_view::read_sole(const QString &chosen)
{
	fzn_rpc_library_sole_t v = {};

	m_sole.clear();
	m_sole_files.clear();
	m_sole_names.clear();
	m_sole_order.clear();
	if (!chosen.startsWith(QLatin1String("alone:")))
		return;
	/* A NODE FROM BEFORE cannot say: the files are shown together, as till now. */
	if (fzn_rpc_library_sole(&m_rpc->c, &v) == FZN_RPC_OK) {
		for (size_t i = 0; i < v.count; i++) {
			const QByteArray host = QByteArray((const char *)v.entries[i].host, 8).toHex();

			m_sole.insert(QByteArray((const char *)v.entries[i].root, 32), host);
			if (!m_sole_files[host]++)
				m_sole_order << host;
		}
	}
	fzn_rpc_library_sole_release(&v);
	if (m_sole_order.isEmpty())
		return;
	/* THIS DEVICE is none of its siblings. */
	const int named = fzn_rpc_siblings_each(
	        &m_rpc->c,
	        [](void *ctx, const fzn_rpc_sibling_entry_t *e) {
		        fzn_library_view *w = (fzn_library_view *)ctx;
		        const QByteArray host = QByteArray((const char *)e->host_pubkey, 8).toHex();

		        if (w->m_sole_files.contains(host))
			        w->m_sole_names.insert(host, e->name_len ? QString::fromUtf8((const char *)e->name, (int)e->name_len)
			                                                  : QString::fromLatin1(host.left(8)));
	        },
	        this);
	for (const QByteArray &host : m_sole_order)
		if (!m_sole_names.contains(host))
			m_sole_names.insert(host, named == FZN_RPC_OK ? tr("this device") : QString::fromLatin1(host.left(8)));
	std::stable_sort(m_sole_order.begin(), m_sole_order.end(),
	                 [this](const QByteArray &a, const QByteArray &b) { return m_sole_files.value(a) > m_sole_files.value(b); });
}

/* EACH FILE SHOWN OR HIDDEN by what is being found, and said: how many of
 * how many, or that none matches. */
/* THE PAGE IN THE TABLE'S PLACE: the file's own acts and the find box
 * give way, the kind chooser stays to go back. */
void fzn_library_view::show_page(QWidget *page)
{
	const std::initializer_list<QWidget *> acts = { m_table, m_find,   m_play_button, m_fetch,  m_add,
		                                        m_share, m_save,   m_verify,      m_remove, m_detail,
		                                        m_keeps, m_all,    m_open };
	const bool shown = page == m_duplicates, was = !m_duplicates->isHidden() || !m_space->isHidden();

	if (was != (page != nullptr)) {
		for (QWidget *w : acts)
			w->setVisible(!page);
	}
	m_duplicates->setVisible(shown);
	/* COUNTED AS IT IS OPENED, sec 2301, and by its own button after: every refresh of the
	 * library comes here too, and would take the conversation opened from under a person. */
	const bool counted = !m_space->isHidden();
	m_space->setVisible(page == m_space);
	m_refresh->setVisible(page != m_space);
	if (page == m_space && !counted)
		m_space->refresh();
	m_keep_panel->setVisible(!page && m_keeps->isChecked());
	/* THE NOTICE BESIDE WHAT RAISED IT, sec 1705: under the page and its
	 * buttons while it is shown, under the file's acts otherwise. */
	m_col->removeWidget(m_confirm);
	m_col->insertWidget(m_col->indexOf(shown ? (QWidget *)m_duplicates : m_keep_panel) + 1, m_confirm);
	if (shown) {
		QHash<QByteArray, QPair<QString, QString>> names;

		for (int r = 0; r < m_table->rowCount(); r++)
			names.insert(m_table->item(r, 0)->data(ROLE_ROOT).toByteArray(),
			             qMakePair(m_table->item(r, 0)->text(), m_table->item(r, 1)->text()));
		m_duplicates->set_names(names);
		(void)m_duplicates->refresh();
	}
}

void fzn_library_view::apply_filter(const QList<int> *only)
{
	const QString text = m_find->text().trimmed();
	const QString kind = m_kind->currentData().toString();
	int shown = 0, r;

	show_page(kind == QLatin1String("duplicates:") ? (QWidget *)m_duplicates : kind == QLatin1String("space:") ? m_space : nullptr);
	/* THE PAGE SAYS ITS OWN: no count of files shown under it. */
	if (kind == QLatin1String("duplicates:") || kind == QLatin1String("space:")) {
		if (!m_filter_said.isEmpty() && m_status->text() == m_filter_said)
			m_status->clear();
		m_filter_said.clear();
		return;
	}
	const auto judge = [&](int at) {
		const QString name = m_table->item(at, 0)->text();
		const QString k = m_table->item(at, 1)->text();
		const bool show = (text.isEmpty() || name.contains(text, Qt::CaseInsensitive)
		                   || k.contains(text, Qt::CaseInsensitive))
		                  && (kind.isEmpty() || k == kind
		                      || (kind == QLatin1String("alone:")
		                          && m_table->item(at, 0)->data(ROLE_HOLDERS).toUInt() < 2u)
		                      || (kind.size() > 6 && kind.startsWith(QLatin1String("alone:"))
		                          && m_sole.value(m_table->item(at, 0)->data(ROLE_ROOT).toByteArray()) == kind.mid(6).toLatin1())
		                      || (kind.endsWith(QLatin1String("/*")) && k.startsWith(kind.chopped(1))));
		const bool was = !m_table->isRowHidden(at);

		if (was != show)
			m_table->setRowHidden(at, !show);
		return (int)show - (int)was;
	};
	/* THOSE THAT CHANGED, sec 2206, or every row where what is looked for has. */
	if (only) {
		for (const int at : *only)
			m_shown += judge(at);
	} else {
		m_shown = m_table->rowCount();
		for (r = 0; r < m_table->rowCount(); r++) {
			(void)judge(r);
			m_shown -= m_table->isRowHidden(r);
		}
	}
	shown = m_shown;
	/* A FILE CHOSEN AND NOW HIDDEN is not acted on unseen. */
	r = m_table->currentRow();
	if (r >= 0 && m_table->isRowHidden(r)) {
		m_table->setCurrentCell(-1, -1);
		select(-1);
	}
	if (text.isEmpty() && kind.isEmpty()) {
		if (!m_filter_said.isEmpty() && m_status->text() == m_filter_said)
			m_status->clear();
		m_filter_said.clear();
		if (m_status->text().isEmpty()) {
			m_filter_said = m_safe;
			m_status->setText(m_safe);
			fzn_keep_answer::said(m_status);
		}
		return;
	}
	if (!m_table->rowCount())
		return;
	m_filter_said = shown ? tr("%1 of %2 files shown.").arg(shown).arg(m_table->rowCount())
	                      : tr("No file matches.");
	m_status->setText(m_filter_said);
	fzn_keep_answer::said(m_status);
}

void fzn_library_view::set_find(const QString &text) { m_find->setText(text); }

void fzn_library_view::set_kind(const QString &kind)
{
	/* ONE NO FILE HAS is shown as asked, with nothing under it (sec 2205). */
	if (!kind.isEmpty() && m_kind->findData(kind) < 0)
		m_kind->addItem(kind_words(kind), kind);
	m_kind->setCurrentIndex(qMax(0, m_kind->findData(kind.isEmpty() ? QString() : kind)));
}

QStringList fzn_library_view::kinds() const
{
	QStringList out;
	for (int i = 1; i < m_kind->count(); i++)
		out << m_kind->itemText(i);
	return out;
}

void fzn_library_view::select(int row)
{
	bool chosen = row >= 0 && row < m_table->rowCount() && !m_table->isRowHidden(row);
	if (chosen && m_table->currentRow() != row)
		m_table->setCurrentCell(row, 0);
	/* NOTHING CHOSEN CLEARS THE ROW TOO: an act reads the current row, and a
	 * refresh no longer clears it (sec 1225). */
	if (!chosen && m_table->currentRow() >= 0)
		m_table->setCurrentCell(-1, -1);
	/* A FILE ALREADY HERE is not asked for again. */
	/* A FILE ALREADY HERE, or on its way, is not asked for again. */
	m_fetch->setEnabled(chosen && !m_table->item(row, 0)->data(ROLE_HERE).toBool()
	                    && !m_table->item(row, 0)->data(ROLE_ARRIVING).toBool());
	/* WHAT A FILE HERE OFFERS: played while it arrives too; the rest want
	 * its bytes on this host. */
	const bool here = chosen && m_table->item(row, 0)->data(ROLE_HERE).toBool();
	const bool arriving = chosen && m_table->item(row, 0)->data(ROLE_ARRIVING).toBool();
	m_play_button->setEnabled(chosen && m_play);
	m_share->setEnabled(here);
	m_save->setEnabled(here || arriving);
	m_verify->setEnabled(here);
	m_open->setEnabled(chosen);
	/* A FILE ON ITS WAY, STOPPED WHERE IT WAS ASKED FOR (sec 1812): the
	 * node ends the fetch and lets what arrived go (sec 1810), so Remove
	 * is offered for it too, saying which it does. */
	m_remove->setEnabled(here || arriving);
	m_remove->setText(arriving && !here ? tr("Stop getting it") : tr("Remove"));
	/* A QUESTION ABOUT ANOTHER FILE is not left to be answered for this one
	 * -- but the same file chosen again, as a refresh's kept place chooses
	 * it at every poll, keeps the question (sec 1734): "Remove ...?" and
	 * the duplicates page's were gone within two seconds, before a person
	 * could answer them. */
	{
		const QByteArray root = chosen ? m_table->item(row, 0)->data(ROLE_ROOT).toByteArray() : QByteArray();

		if (root != m_chosen_root)
			m_confirm->say(QString());
		m_chosen_root = root;
	}
	read_shares();
	read_detail();
}

bool fzn_library_view::fetch()
{
	int row = m_table->currentRow();
	if (row < 0 || row >= m_table->rowCount() || m_table->item(row, 0)->data(ROLE_HERE).toBool()
	    || m_table->item(row, 0)->data(ROLE_ARRIVING).toBool())
		return false;
	QByteArray root = m_table->item(row, 0)->data(ROLE_ROOT).toByteArray();
	fzn_rpc_blob_fetch_resp_t out;
	if (fzn_rpc_blob_fetch(&m_rpc->c, (const uint8_t *)root.constData(), &out) != FZN_RPC_OK) {
		say(failed_words(m_rpc));
		return false;
	}
	say(tr("Asked for %1. It arrives in the background.").arg(fzn_own_way(m_table->item(row, 0)->text())));
	m_fetching_said = m_status->text();
	m_fetching->follow(root, m_table->item(row, 0)->text());
	return true;
}

QStringList fzn_library_view::rows() const
{
	QStringList out;
	for (int i = 0; i < m_table->rowCount(); i++) {
		QStringList cells;
		if (m_table->isRowHidden(i))
			continue;
		for (int k = 0; k < m_table->columnCount(); k++)
			cells << m_table->item(i, k)->text();
		out << cells.join(QStringLiteral(" | "));
	}
	return out;
}

QString fzn_library_view::status() const { return m_status->text(); }

void fzn_library_view::on_play(std::function<void(const QByteArray &, const QString &)> play)
{
	m_play = play;
	select(m_table->currentRow());
}

/* THE FILE A DIALOG OR A MENU WAS OPENED FOR, chosen again after it
 * (sec 2025): a refresh or a host moved the choice while it was open. One
 * no longer listed is said, and nothing done. */
bool fzn_library_view::chosen_again(const QByteArray &root, const QString &name)
{
	if (root.size() != 32)
		return false;
	if (chosen_root() == root || select_root(root))
		return true;
	say(tr("%1 is no longer listed; nothing was done with it.").arg(fzn_own_way(name)));
	return false;
}

bool fzn_library_view::select_root(const QByteArray &root)
{
	for (int r = 0; root.size() == 32 && r < m_table->rowCount(); r++) {
		if (m_table->item(r, 0)->data(ROLE_ROOT).toByteArray() != root)
			continue;
		if (m_table->isRowHidden(r)) {
			set_find(QString());
			set_kind(QString());
		}
		select(r);
		m_table->scrollToItem(m_table->item(r, 0));
		return m_table->currentRow() == r;
	}
	return false;
}

QByteArray fzn_library_view::chosen_root() const
{
	const int row = m_table->currentRow();
	return row >= 0 && row < m_table->rowCount() ? m_table->item(row, 0)->data(ROLE_ROOT).toByteArray()
	                                             : QByteArray();
}

QString fzn_library_view::chosen_name() const
{
	const int row = m_table->currentRow();
	return row >= 0 && row < m_table->rowCount() ? m_table->item(row, 0)->text() : QString();
}

static bool chosen_here(const QTableWidget *t)
{
	const int row = t->currentRow();
	return row >= 0 && row < t->rowCount() && t->item(row, 0)->data(ROLE_HERE).toBool();
}

/* ON ITS WAY HERE, and not held yet: its fetch is what Remove stops. */
static bool chosen_arriving(const QTableWidget *t)
{
	const int row = t->currentRow();
	return row >= 0 && row < t->rowCount() && !t->item(row, 0)->data(ROLE_HERE).toBool()
	       && t->item(row, 0)->data(ROLE_ARRIVING).toBool();
}

/* WHOM THE CHOSEN FILE IS SHARED WITH, read when it is chosen. */
void fzn_library_view::read_shares()
{
	fzn_rpc_file_share_t *s = nullptr;
	size_t room = 0, n = 0, i;
	const QByteArray root = chosen_root();

	m_shares.clear();
	if (root.size() != 32 || !chosen_here(m_table)
	    || fzn_rpc_file_shares(&m_rpc->c, (const uint8_t *)root.constData(), &s, &room, &n) != FZN_RPC_OK) {
		free(s);
		return;
	}
	for (i = 0; i < n; i++)
		m_shares << (s[i].kind == FZN_RPC_FILE_SHARE_EVERYONE ? tr("every contact")
		             : s[i].kind == FZN_RPC_FILE_SHARE_GROUP  ? QStringLiteral("@") + QString::fromUtf8(s[i].name)
		                                                      : QString::fromUtf8(s[i].name));
	free(s);
	if (!m_shares.isEmpty())
		m_status->setText(tr("Shared with %1.").arg(m_shares.join(QStringLiteral(", "))));
}

QStringList fzn_library_view::shares() const { return m_shares; }

bool fzn_library_view::play()
{
	const int row = m_table->currentRow();
	const QByteArray root = chosen_root();
	if (root.size() != 32 || !m_play)
		return false;
	/* HELD NOWHERE HERE: asked for, and handed on at once -- the host's
	 * player plays it as it arrives (sec 1493). */
	if (!m_table->item(row, 0)->data(ROLE_HERE).toBool() && !m_table->item(row, 0)->data(ROLE_ARRIVING).toBool()
	    && !fetch())
		return false;
	m_play(root, chosen_name());
	return true;
}

bool fzn_library_view::share(const QString &to)
{
	const QByteArray root = chosen_root(), who = to.toUtf8();
	if (root.size() != 32 || !chosen_here(m_table))
		return false;
	if (fzn_rpc_file_share(&m_rpc->c, (const uint8_t *)root.constData(), to.isEmpty() ? nullptr : who.constData(), 1)
	    != FZN_RPC_OK) {
		say(failed_words(m_rpc));
		return false;
	}
	read_shares();
	say(to.isEmpty() ? tr("%1 is shared with every contact.").arg(fzn_own_way(chosen_name()))
	                               : tr("%1 is shared with %2.").arg(fzn_own_way(chosen_name()), to));
	return true;
}

bool fzn_library_view::unshare(const QString &to)
{
	const QByteArray root = chosen_root(), who = to.toUtf8();
	if (root.size() != 32 || !chosen_here(m_table))
		return false;
	if (fzn_rpc_file_share(&m_rpc->c, (const uint8_t *)root.constData(), to.isEmpty() ? nullptr : who.constData(), 0)
	    != FZN_RPC_OK) {
		say(failed_words(m_rpc));
		return false;
	}
	read_shares();
	say(to.isEmpty() ? tr("%1 is no longer shared with every contact.").arg(fzn_own_way(chosen_name()))
	                               : tr("%1 is no longer shared with %2.").arg(fzn_own_way(chosen_name()), to));
	return true;
}

bool fzn_library_view::save_to(const QString &path)
{
	const QByteArray root = chosen_root();
	const int row = m_table->currentRow();
	if (root.size() != 32 || path.isEmpty() || row < 0)
		return false;
	if (m_work->running()) {
		say(tr("Other work runs here; wait for it, or stop it."));
		return false;
	}
	const bool here = chosen_here(m_table), arriving = m_table->item(row, 0)->data(ROLE_ARRIVING).toBool();
	/* A PHONE'S PICKER GIVES content://, which only the app can open, and
	 * a file still arriving has only its playable part: both read slice
	 * by slice here. */
	if (!here || path.startsWith(QLatin1String("content:")))
		return (here || arriving) && save_slices(root, path);
	return save_whole(root, path, chosen_name(), 0);
}

/* THE WHOLE FILE WRITTEN TO `path` a part a step; with `how` FZN_OPEN_*, the
 * copy handed on when it is written (sec 1991). */
bool fzn_library_view::save_whole(const QByteArray &root, const QString &path, const QString &name, int how)
{
	/* A PART A REQUEST, sec 1706, AND THE PERSON GOES ON, sec 1710: one
	 * export of a whole file held the node and this window as long as it
	 * took. Each part continues the file the parts before made, how much is
	 * out said between them; the file, its name and the place are the ones
	 * chosen at the start, whatever is chosen meanwhile. */
	struct save { QByteArray root, where; QString path, name; uint64_t at = 0; int how = 0; };
	auto st = std::make_shared<save>();
	st->root = root;
	st->where = path.toUtf8();
	st->path = path;
	st->name = name;
	st->how = how;
	m_stop->setText(how ? tr("Stop") : tr("Stop saving"));
	m_stop->show();
	m_work->start(
	        [this, st]() {
		        fzn_rpc_blob_export_resp_t out;
		        uint64_t next = 0;
		        if (fzn_rpc_blob_export_part(&m_rpc->c, (const uint8_t *)st->root.constData(), nullptr,
		                                     st->where.constData(), (size_t)st->where.size(), st->at, &next, &out)
		            != FZN_RPC_OK) {
			        m_stop->hide();
			        say(failed_words(m_rpc));
			        /* NOTHING HALF-SAVED left at the place chosen. */
			        if (st->at)
				        QFile::remove(st->path);
			        return (int)FZN_WORK_DONE;
		        }
		        st->at = next;
		        if (next) {
			        m_status->setText(tr("Saving %1: %2 of %3...")
			                                  .arg(fzn_own_way(st->name), fzn_size_words(next), fzn_size_words(out.byte_len)));
			        return (int)FZN_WORK_MORE;
		        }
		        m_stop->hide();
		        /* PRIVATE, as everything this host keeps is (sec 1493). */
		        QFile::setPermissions(st->path, QFileDevice::ReadOwner | QFileDevice::WriteOwner);
		        if (st->how)
			        hand_on(st->root, st->how, st->path, st->name);
		        else
			        say(tr("Saved %1 to %2.").arg(fzn_size_words(out.byte_len), st->path));
		        return (int)FZN_WORK_DONE;
	        },
	        [this, st]() {
		        m_stop->hide();
		        QFile::remove(st->path);
		        say(st->how ? tr("Stopped getting %1 ready to open; nothing was kept.").arg(fzn_own_way(st->name))
		                    : tr("Stopped saving %1; nothing was kept.").arg(fzn_own_way(st->name)));
	        });
	return true;
}

/* A FILE OPENED OR SHARED BY ANOTHER PROGRAM, sec 1991: here whole, a copy
 * written in this view's own folder and handed to the host; not here, asked
 * for, and looked after until it is -- for a day. */
bool fzn_library_view::open_file(int how)
{
	const QByteArray root = chosen_root();
	const int row = m_table->currentRow();

	if (root.size() != 32 || row < 0 || (how != FZN_OPEN_VIEW && how != FZN_OPEN_SHARE) || !fzn_can_open_file(how))
		return false;
	const QString name = chosen_name();
	/* REFUSED BY ITS NAME BEFORE IT IS ASKED FOR, sec 2038. */
	if (how == FZN_OPEN_VIEW && refused_open(root, QString(), name))
		return false;
	if (chosen_here(m_table))
		return open_copy(root, name, how);
	if (!m_table->item(row, 0)->data(ROLE_ARRIVING).toBool() && !fetch())
		return false;
	m_open_root = root;
	m_open_name = name;
	m_open_how = how;
	m_open_at = QDateTime::currentSecsSinceEpoch();
	m_open_look->start();
	say((how == FZN_OPEN_SHARE ? tr("Asked for %1. It is shared when it arrives.")
	                           : tr("Asked for %1. It is opened when it arrives."))
	            .arg(fzn_own_way(name)));
	return true;
}

bool fzn_library_view::open_copy(const QByteArray &root, const QString &name, int how)
{
	if (m_work->running()) {
		say(tr("Other work runs here; wait for it, or stop it."));
		return false;
	}
	if (!m_copies)
		m_copies = new QTemporaryDir(fzn_staged_template("open"));
	const QString path = fzn_open_copy_path(*m_copies, root, name);
	if (path.isEmpty()) {
		say(tr("%1 could not be opened: no room for a copy of it here.").arg(fzn_own_way(name)));
		return false;
	}
	/* A COPY HANDED ON BEFORE is written again: the node writes only a new
	 * file, and the program that had it may have changed it. */
	QFile::remove(path);
	return save_whole(root, path, name, how);
}

/* THE FILE WAITED FOR, looked at on a tick: whole, its copy begun; still on
 * its way, looked at again; past a day, let go and said. */
bool fzn_library_view::open_landed()
{
	fzn_rpc_blob_status_resp_t st;

	if (m_open_root.isEmpty()) {
		m_open_look->stop();
		return false;
	}
	memset(&st, 0, sizeof st);
	if (fzn_rpc_blob_status(&m_rpc->c, (const uint8_t *)m_open_root.constData(), &st) != FZN_RPC_OK || !st.known
	    || !st.complete) {
		if (QDateTime::currentSecsSinceEpoch() - m_open_at >= FZN_LIBRARY_OPEN_WAIT_S) {
			say(tr("%1 did not arrive within a day and is no longer waited for; open it again to ask once more.")
			            .arg(fzn_own_way(m_open_name)));
			m_open_root.clear();
			m_open_look->stop();
		}
		return false;
	}
	/* OTHER WORK RUNNING: looked at again on the next tick. */
	if (m_work->running())
		return false;
	const QByteArray root = m_open_root;
	m_open_root.clear();
	m_open_look->stop();
	return open_copy(root, m_open_name, m_open_how);
}

bool fzn_library_view::open_waiting() const { return !m_open_root.isEmpty(); }

/* A FILE THAT OPENING WOULD RUN, sec 2038: handed to no opener, the host's
 * or the desktop's; why said, Save offered in its place, and the copy
 * written for it removed. */
bool fzn_library_view::refused_open(const QByteArray &root, const QString &path, const QString &name)
{
	const QString runs = fzn_open_runs(path, name);
	if (runs.isEmpty())
		return false;
	if (!path.isEmpty())
		QFile::remove(path);
	say(fzn_open_refused_words(name, runs));
	m_confirm->offer(fzn_open_refused_words(name, runs), tr("Save..."), [this, root, name]() {
		const QString to = QFileDialog::getSaveFileName(this, tr("Save the file"), name);
		if (to.isEmpty())
			return;
		if (chosen_root() == root)
			(void)save_to(to);
		else
			(void)save_whole(root, to, name, 0);
	});
	return true;
}

/* For Open, not where opening it would run it (sec 2038). */
void fzn_library_view::hand_on(const QByteArray &root, int how, const QString &path, const QString &name)
{
	if (how == FZN_OPEN_VIEW && refused_open(root, path, name))
		return;
	if (fzn_open_file(how, path, name))
		say(how == FZN_OPEN_SHARE ? tr("%1 handed on to share.").arg(fzn_own_way(name)) : tr("Opened %1.").arg(fzn_own_way(name)));
	else
		say(how == FZN_OPEN_SHARE ? tr("Nothing here took %1 to share.").arg(fzn_own_way(name))
		                          : tr("Nothing here opens %1; save it instead.").arg(fzn_own_way(name)));
}

/* THE PLAYABLE PART, in order from the start, until the read catches the
 * fetch or the file ends -- a slice a step, the person going on (sec
 * 1710). */
bool fzn_library_view::save_slices(const QByteArray &root, const QString &path)
{
	struct slices {
		QByteArray root;
		QString path, name;
		fzn_save_out out;
		fzn_rpc_library_play_resp_t slice;
		uint64_t at = 0;
	};
	auto st = std::make_shared<slices>();
	st->root = root;
	st->path = path;
	st->name = chosen_name();
	if (!st->out.begin(path)) {
		say(tr("%1 could not be written: %2").arg(fzn_picked_shown(path), st->out.to().errorString()));
		return false;
	}
	if (!path.startsWith(QLatin1String("content:")))
		st->out.to().setPermissions(QFileDevice::ReadOwner | QFileDevice::WriteOwner);
	m_stop->setText(tr("Stop saving"));
	m_stop->show();
	m_work->start(
	        [this, st]() {
		        fzn_rpc_library_play_resp_t *slice = &st->slice;
		        auto ended = [this, st](const QString &said, bool keep = false) {
			        if (!keep)
				        st->out.drop();
			        m_stop->hide();
			        say(said);
			        return (int)FZN_WORK_DONE;
		        };
		        if (fzn_rpc_library_play(&m_rpc->c, (const uint8_t *)st->root.constData(), st->at,
		                                 FZN_RPC_LIBRARY_PLAY_MAX_SLICE, slice)
		            != FZN_RPC_OK)
			        return ended(failed_words(m_rpc));
		        if (slice->data_len
		            && st->out.to().write((const char *)slice->data, (qint64)slice->data_len) != (qint64)slice->data_len)
			        return ended(tr("%1 could not be written: %2").arg(fzn_picked_shown(st->path), st->out.to().errorString()));
		        st->at += slice->data_len;
		        if (slice->underrun || !slice->data_len) {
			        const bool whole = !slice->underrun && slice->complete;
			        if (!st->at)
				        return ended(tr("Nothing of %1 has arrived to save yet.").arg(fzn_own_way(st->name)));
			        if (!st->out.keep())
				        return ended(tr("%1 could not be written: %2").arg(fzn_picked_shown(st->path), st->out.to().errorString()));
			        return ended(whole ? tr("Saved %1 to %2.").arg(fzn_size_words(st->at), st->path)
			                           : tr("Saved the %1 that has arrived to %2; the rest is still coming.")
			                                     .arg(fzn_size_words(st->at), st->path),
			                     true);
		        }
		        /* HOW MUCH IS SAVED, slice by slice (sec 1705): in its own
		         * status, not the host's notice -- a count, not an act. */
		        m_status->setText(tr("Saving %1: %2 so far...").arg(fzn_own_way(st->name), fzn_size_words(st->at)));
		        return (int)FZN_WORK_MORE;
	        },
	        [this, st]() {
		        st->out.drop();
		        m_stop->hide();
		        say(tr("Stopped saving %1; nothing was kept.").arg(fzn_own_way(st->name)));
	        });
	return true;
}

void fzn_library_view::say(const QString &line)
{
	m_status->setText(line);
	if (m_notice_told && !line.isEmpty())
		m_notice_told(line);
}

void fzn_library_view::ask_remove()
{
	if (chosen_arriving(m_table)) {
		m_confirm->offer(tr("Stop getting %1? What has arrived is let go.").arg(fzn_own_way(chosen_name())),
		                 tr("Stop"), [this]() { (void)remove(); });
		return;
	}
	if (!chosen_here(m_table))
		return;
	/* WHO ELSE HAS IT, asked as it is offered, sec 2205: "other hosts keep theirs" was said of
	 * the only copy there was. */
	fzn_rpc_library_else_t other;
	const bool known = fzn_rpc_library_else(&m_rpc->c, (const uint8_t *)chosen_root().constData(), &other) == FZN_RPC_OK;
	const int others = known ? (int)other.others : 0;
	QString ask =
	        !known      ? tr("Remove this device's copy of %1? Whether another device has it could not be read.").arg(fzn_own_way(chosen_name()))
	        : others > 0 ? tr("Remove this device's copy of %1? %n other device(s) of yours have it.", nullptr, others)
	                               .arg(fzn_own_way(chosen_name()))
	                     : tr("Remove %1? None of your other devices has it: it will be gone.").arg(fzn_own_way(chosen_name()));

	/* A COPY ON A DEVICE NOT HEARD OF, sec 2216: said, as it may be all there is to count on. */
	if (others && other.heard_s > 86400)
		ask += QLatin1Char(' ')
		       + tr("None of them was heard of for %1; the last was %2.")
		                 .arg(fzn_span_words((uint32_t)qMin<long long>(other.heard_s, UINT32_MAX) / 86400u * 86400u), QString::fromUtf8(other.name));
	m_confirm->offer(ask, tr("Remove"), [this]() { (void)remove(); });
}

/* WHOM A FILE CAN BE SHARED WITH, as the entries of `menu`, each its `to` as its data. */
void fzn_library_view::add_receivers(QMenu *menu)
{
	fzn_rpc_peer_list_resp_t peers;
	fzn_rpc_group_list_resp_t groups;
	size_t i;

	memset(&peers, 0, sizeof peers);
	memset(&groups, 0, sizeof groups);
	menu->addAction(tr("With every contact"))->setData(QString());
	if (fzn_rpc_peer_list(&m_rpc->c, &peers) == FZN_RPC_OK)
		for (i = 0; i < peers.count; i++)
			if (peers.entries[i].state == FZN_RPC_CONTACT_ACTIVE)
				/* A `&` IN A NAME SHOWN, sec 2037: a menu reads one as its
				 * key's mark, and "Tom & Jo" showed as "Tom  Jo". */
				menu->addAction(tr("With %1").arg(QString::fromUtf8(peers.entries[i].name).replace(QLatin1Char('&'), QStringLiteral("&&"))))
				        ->setData(QString::fromUtf8(peers.entries[i].name));
	if (fzn_rpc_group_list(&m_rpc->c, &groups) == FZN_RPC_OK)
		for (i = 0; i < groups.count; i++) {
			const QString g = QStringLiteral("@") + QString::fromUtf8(groups.entries[i].name,
			                                                          (int)groups.entries[i].name_len);
			menu->addAction(tr("With %1").arg(QString(g).replace(QLatin1Char('&'), QStringLiteral("&&"))))->setData(g);
		}
	free(peers.entries);
	free(groups.entries);
}

/* ---- every file shown, sec 2205 --------------------------------------------------- */

/* AN ALBUM SHARED, A FOLDER GOT, ROOM MADE: what was done to one file at a time is done to
 * every file the finder and the kind show. Removed are those another device has alone. */
bool fzn_library_view::is_one_of(int row, int what) const
{
	return !m_table->isRowHidden(row) && can_be(row, what);
}

/* THE FILE OF `row`, shown or not, as it stands now: whether `what` is for it. */
bool fzn_library_view::can_be(int row, int what) const
{
	const QTableWidgetItem *it = m_table->item(row, 0);
	const bool here = it->data(ROLE_HERE).toBool();

	return what == FZN_LIBRARY_ALL_GET      ? !here && !it->data(ROLE_ARRIVING).toBool()
	       : what == FZN_LIBRARY_ALL_REMOVE ? here && it->data(ROLE_HOLDERS).toUInt() >= 2u
	                                        : here;
}

QList<QByteArray> fzn_library_view::roots_of_all(int what) const
{
	QList<QByteArray> roots;

	for (int r = 0; r < m_table->rowCount(); r++)
		if (is_one_of(r, what))
			roots << m_table->item(r, 0)->data(ROLE_ROOT).toByteArray();
	return roots;
}

int fzn_library_view::count_all(int what) const { return (int)roots_of_all(what).size(); }

void fzn_library_view::ask_all(int what, const QString &to)
{
	/* THE FILES THE QUESTION IS ABOUT, sec 2209: those shown now. The list is read again
	 * while it stands, and the finder may be written in; the button is for these. */
	const QList<QByteArray> roots = roots_of_all(what);
	const int n = (int)roots.size();
	uint64_t bytes = 0;
	int alone = 0;
	bool keeps = false;

	if (!n)
		return;
	if (what == FZN_LIBRARY_ALL_GET) {
		(void)all(what, to, roots);
		return;
	}
	if (what == FZN_LIBRARY_ALL_SHARE) {
		m_confirm->offer(to.isEmpty() ? tr("Share the %n file(s) shown with every contact?", nullptr, n)
		                              : tr("Share the %n file(s) shown with %1?", nullptr, n).arg(to),
		                 tr("Share"), [this, to, roots]() { (void)all(FZN_LIBRARY_ALL_SHARE, to, roots); });
		return;
	}
	for (int r = 0; r < m_table->rowCount(); r++) {
		if (is_one_of(r, what))
			bytes += m_table->item(r, 0)->data(ROLE_SIZE).toULongLong();
		else if (!m_table->isRowHidden(r) && m_table->item(r, 0)->data(ROLE_HERE).toBool())
			alone++;
	}
	for (const QCheckBox *k : m_keep)
		keeps = keeps || k->isChecked();
	QString ask = tr("Remove this device's copy of %n file(s), %1? Each is on another device of yours.", nullptr, n)
	                      .arg(fzn_size_words(bytes));
	if (alone)
		ask += QLatin1Char(' ') + tr("%n file(s) no other device has will stay.", nullptr, alone);
	if (keeps)
		ask += QLatin1Char(' ')
		       + tr("This device keeps copies of some kinds, and will get those again unless that is unticked first.");
	m_confirm->offer(ask, tr("Remove"), [this, roots]() { (void)all(FZN_LIBRARY_ALL_REMOVE, QString(), roots); });
}

/* WHETHER EACH OTHER DEVICE THAT HAS `root` has been silent for longer than its copy is counted
 * on, sec 2216. The devices are asked for once, into `heard`; what cannot be read is no silence. */
bool fzn_library_view::silent_elsewhere(const uint8_t *root, QHash<QByteArray, long long> *heard)
{
	uint8_t who[64][8];
	size_t n = 0, total = 0;
	int here = 0;
	bool silent = false;

	const auto keep = [](void *ctx, const fzn_rpc_sibling_entry_t *e) {
		((QHash<QByteArray, long long> *)ctx)->insert(QByteArray((const char *)e->host_pubkey, 8), e->heard_s);
	};
	if (heard->isEmpty())
		(void)fzn_rpc_siblings_each(&m_rpc->c, keep, heard);
	if (fzn_rpc_library_holders(&m_rpc->c, root, who, sizeof who / sizeof who[0], &n, &total, &here) != FZN_RPC_OK)
		return false;
	for (size_t i = 0; i < n; i++) {
		const auto at = heard->constFind(QByteArray((const char *)who[i], 8));

		/* THIS DEVICE is none of its siblings. */
		if (at == heard->constEnd())
			continue;
		if (at.value() <= FZN_RPC_ELSE_COUNTED_S)
			return false;
		silent = true;
	}
	return silent;
}

/* `what` with each of `roots` it is still for: one that has come to be on this device alone
 * since it was asked about is not removed. */
bool fzn_library_view::all(int what, const QString &to, const QList<QByteArray> &roots)
{
	/* `heard`, each device by the first bytes of its key: seconds since it was heard of. */
	struct many { QList<QByteArray> roots; int at = 0, did = 0, silent = 0; QString why; QHash<QByteArray, long long> heard; };
	auto st = std::make_shared<many>();

	if (m_work->running()) {
		say(tr("Other work runs here; wait for it, or stop it."));
		return false;
	}
	for (int r = 0; r < m_table->rowCount(); r++)
		if (can_be(r, what) && roots.contains(m_table->item(r, 0)->data(ROLE_ROOT).toByteArray()))
			st->roots << m_table->item(r, 0)->data(ROLE_ROOT).toByteArray();
	if (st->roots.isEmpty()) {
		say(tr("None of those files can be any more: the library has changed."));
		return false;
	}
	const auto ended = [this, st, what, to](bool stopped) {
		const int left = (int)st->roots.size() - st->did - st->silent;
		QString line = what == FZN_LIBRARY_ALL_GET
		                       ? tr("Asked for %n file(s). They arrive in the background.", nullptr, st->did)
		               : what == FZN_LIBRARY_ALL_REMOVE
		                       ? tr("%n file(s) removed from this device.", nullptr, st->did)
		               : to.isEmpty() ? tr("%n file(s) shared with every contact.", nullptr, st->did)
		                              : tr("%n file(s) shared with %1.", nullptr, st->did).arg(to);

		m_stop->hide();
		if (stopped)
			line += QLatin1Char(' ') + tr("Stopped with %n to go.", nullptr, (int)st->roots.size() - st->at);
		else if (left)
			line += QLatin1Char(' ') + tr("%n could not be: %1", nullptr, left).arg(st->why);
		if (st->silent)
			line += QLatin1Char(' ')
			        + tr("%n stayed: no other device that has them was heard of for a month.", nullptr, st->silent);
		(void)refresh();
		say(line);
	};
	m_stop->setText(tr("Stop"));
	m_stop->show();
	return m_work->start(
	        [this, st, what, to, ended]() {
		        const QByteArray who = to.toUtf8();
		        const uint8_t *root = (const uint8_t *)st->roots[st->at].constData();
		        fzn_rpc_blob_fetch_resp_t out;
		        /* ONLY ON DEVICES SILENT FOR LONG, sec 2216: not removed by the hundred. */
		        const bool silent = what == FZN_LIBRARY_ALL_REMOVE && silent_elsewhere(root, &st->heard);
		        const int rc = silent ? (int)FZN_RPC_OK
		                       : what == FZN_LIBRARY_ALL_GET ? fzn_rpc_blob_fetch(&m_rpc->c, root, &out)
		                       : what == FZN_LIBRARY_ALL_REMOVE
		                               ? fzn_rpc_file_remove(&m_rpc->c, root)
		                               : fzn_rpc_file_share(&m_rpc->c, root, to.isEmpty() ? nullptr : who.constData(), 1);

		        if (silent)
			        st->silent++;
		        else if (rc == FZN_RPC_OK)
			        st->did++;
		        else if (st->why.isEmpty())
			        st->why = failed_words(m_rpc);
		        if (++st->at == st->roots.size()) {
			        ended(false);
			        return (int)FZN_WORK_DONE;
		        }
		        m_status->setText((what == FZN_LIBRARY_ALL_GET      ? tr("Asking: %1 of %2...")
		                           : what == FZN_LIBRARY_ALL_REMOVE ? tr("Removing: %1 of %2...")
		                                                            : tr("Sharing: %1 of %2..."))
		                                  .arg(st->at)
		                                  .arg(st->roots.size()));
		        return (int)FZN_WORK_MORE;
	        },
	        [ended]() { ended(true); });
}

void fzn_library_view::choose_all()
{
	QMenu menu;
	const int get = count_all(FZN_LIBRARY_ALL_GET), here = count_all(FZN_LIBRARY_ALL_SHARE),
	          remove = count_all(FZN_LIBRARY_ALL_REMOVE);

	menu.addAction(tr("Get %n file(s) not here", nullptr, get))->setData(QStringLiteral("!get"));
	menu.actions().last()->setEnabled(get > 0);
	menu.addAction(tr("Remove %n file(s) another device has", nullptr, remove))->setData(QStringLiteral("!remove"));
	menu.actions().last()->setEnabled(remove > 0);
	QMenu *share = menu.addMenu(tr("Share %n file(s) here", nullptr, here));
	add_receivers(share);
	share->setEnabled(here > 0);
	QAction *a = fzn_menu_exec(&menu, m_all, m_all->mapToGlobal(QPoint(0, m_all->height())));
	if (!a || a->menu())
		return;
	const QString said = a->data().toString();
	if (said == QLatin1String("!get"))
		ask_all(FZN_LIBRARY_ALL_GET, QString());
	else if (said == QLatin1String("!remove"))
		ask_all(FZN_LIBRARY_ALL_REMOVE, QString());
	else
		ask_all(FZN_LIBRARY_ALL_SHARE, said);
}

void fzn_library_view::ask_share(const QString &to)
{
	if (!chosen_here(m_table))
		return;
	m_confirm->offer(to.isEmpty() ? tr("Share %1 with every contact?").arg(fzn_own_way(chosen_name()))
	                              : tr("Share %1 with %2?").arg(fzn_own_way(chosen_name()), to),
	                 tr("Share"), [this, to]() { (void)share(to); });
}

QString fzn_library_view::offered() const { return m_confirm->isHidden() ? QString() : m_confirm->text(); }

bool fzn_library_view::confirm() { return m_confirm->act(); }

/* THE CHOSEN FILE'S DETAIL, asked when one is chosen: who holds it, by
 * this user's names for its hosts (sec 1497) -- fuzznetd names a holder by
 * the first eight bytes of its key, matched to the siblings' -- and, for a
 * file here or arriving, how much plays here: a one-byte read is the
 * probe. */
void fzn_library_view::read_detail()
{
	const QByteArray root = chosen_root();
	const int row = m_table->currentRow();
	QStringList said;

	m_detail->clear();
	if (root.size() != 32 || row < 0)
		return;
	{
		int claimed_here = 0;
		QStringList names = fzn_holder_names(&m_rpc->c, root, &claimed_here);

		if (claimed_here || chosen_here(m_table))
			names.prepend(tr("this host"));
		if (!names.isEmpty())
			said << tr("Held by %1.").arg(names.join(QStringLiteral(", ")));
	}
	if (chosen_here(m_table) || m_table->item(row, 0)->data(ROLE_ARRIVING).toBool()) {
		fzn_rpc_library_play_resp_t *probe = new fzn_rpc_library_play_resp_t;
		if (fzn_rpc_library_play(&m_rpc->c, (const uint8_t *)root.constData(), 0, 1, probe) == FZN_RPC_OK)
			said << (probe->complete ? tr("Whole here, %1.").arg(fzn_size_words(probe->size))
			                         : tr("%1 of %2 plays here so far.")
			                                   .arg(fzn_size_words(probe->playable), fzn_size_words(probe->size)));
		delete probe;
	}
	/* A DUPLICATE, sec 1704: which copy trumps, and how they were found. */
	if (m_trump_of.contains(root)) {
		const QByteArray trump = m_trump_of.value(root);
		const QString how = m_found_by.value(root) == QLatin1String("looks")   ? tr("by how it looks")
		                    : m_found_by.value(root) == QLatin1String("sound") ? tr("by how it sounds")
		                                                                      : tr("by its recording");
		QString trump_name;
		int copies = 0;

		for (int r = 0; r < m_table->rowCount(); r++) {
			const QByteArray other = m_table->item(r, 0)->data(ROLE_ROOT).toByteArray();

			if (other == trump)
				trump_name = m_table->item(r, 0)->text();
		}
		for (auto it = m_trump_of.cbegin(); it != m_trump_of.cend(); ++it)
			copies += it.value() == trump && it.key() != trump;
		said << (trump == root ? tr("One of %1 copies found %2; this one is kept where duplicates are removed.")
		                                 .arg(copies + 1)
		                                 .arg(how)
		                       : tr("A copy of %1, found %2; that one is kept where duplicates are removed.")
		                                 .arg(trump_name.isEmpty() ? tr("another file") : trump_name, how));
	}
	m_detail->setText(said.join(QLatin1Char(' ')));
}

QString fzn_library_view::detail() const { return m_detail->text(); }

/* `library/keep` AS THE TICKS SHOW IT: its words, "all" as everything --
 * which stands for the rest, so they wait while it is ticked. */
static const char *const keep_words[4] = { "music", "video", "photos", "all" };

void fzn_library_view::read_keep()
{
	fzn_rpc_config_get_resp_t got;
	QStringList words;

	memset(&got, 0, sizeof got);
	/* UNREAD IS NOT NONE, sec 2025: a setting that could not be read was
	 * shown as nothing kept, and one tick wrote over what was set. The
	 * ticks wait, greyed and said, until it is read. */
	const bool read = fzn_rpc_config_get(&m_rpc->c, "library.keep", 12, &got) == FZN_RPC_OK;
	if (read)
		words = QString::fromUtf8(got.value, (int)got.value_len).split(QLatin1Char(' '), Qt::SkipEmptyParts);
	m_keep_reading = true;
	m_keep_unread = !read;
	for (int k = 0; k < 4; k++)
		m_keep[k]->setChecked(words.contains(QString::fromLatin1(keep_words[k])));
	for (int k = 0; k < 4; k++)
		m_keep[k]->setEnabled(read && (k == 3 || !m_keep[3]->isChecked()));
	m_keep_panel->setToolTip(read ? QString()
	                              : tr("What this device keeps could not be read: %1")
	                                        .arg(QString::fromUtf8(fzn_gui_rpc_silent(m_rpc))));
	m_keep_reading = false;
	weigh_keep();
}

/* WHAT EACH TICK WOULD FETCH, fuzznet sec 2138, said under them before one is made: the bytes of
 * its class this device does not hold. A node that cannot say leaves the line out. Asked while the
 * ticks are shown, sec 2205: the node goes through the whole library for it, and each refresh waited. */
void fzn_library_view::weigh_keep()
{
	QStringList said;

	if (!m_keeps->isChecked())
		return;
	for (int k = 0; k < 4; k++) {
		const QByteArray rule = QByteArrayLiteral("library/keep ") + keep_words[k];
		fzn_rpc_weigh_t w;

		memset(&w, 0, sizeof w);
		if (fzn_rpc_rule_weigh(&m_rpc->c, 0, rule.constData(), (size_t)rule.size(), &w) == FZN_RPC_OK
		    && w.data == FZN_RPC_WEIGH_COPIES && w.weighed && w.here_then > w.here_now)
			said << tr("%1 %2").arg(m_keep[k]->text(), fzn_size_words(w.here_then - w.here_now));
	}
	m_keep_weigh->setText(said.isEmpty() ? QString() : tr("Would be fetched: %1.").arg(said.join(QStringLiteral(", "))));
	m_keep_weigh->setVisible(!said.isEmpty());
}

QString fzn_library_view::keep_weighed() const { return m_keep_weigh->text(); }

/* THE ONE TICK THAT CHANGED, put into the setting as it is NOW, sec 2440: the ticks as this window
 * last read them were written whole, and took back what another window or device had set since. A
 * word this build does not know stays too. */
void fzn_library_view::write_keep(int which)
{
	const QString word = QString::fromLatin1(keep_words[which]);
	fzn_rpc_config_get_resp_t got;
	QStringList words, was;
	int rc;

	if (m_keep_reading)
		return;
	memset(&got, 0, sizeof got);
	if (m_keep_unread || fzn_rpc_config_get(&m_rpc->c, "library.keep", 12, &got) != FZN_RPC_OK) {
		m_confirm->say(tr("Not changed: what this device keeps could not be read, so a tick would write over it."));
		read_keep();
		return;
	}
	was = QString::fromUtf8(got.value, (int)got.value_len).split(QLatin1Char(' '), Qt::SkipEmptyParts);
	for (int k = 0; k < 4; k++)
		if (k == which ? m_keep[k]->isChecked() : was.contains(QString::fromLatin1(keep_words[k])))
			words << QString::fromLatin1(keep_words[k]);
	for (const QString &w : was)
		if (w != word && !words.contains(w))
			words << w;
	/* EVERYTHING stands for the rest. */
	if (words.contains(QStringLiteral("all")))
		words = QStringList({ QStringLiteral("all") });
	const QByteArray v = words.join(QLatin1Char(' ')).toUtf8();
	rc = words.isEmpty() ? fzn_rpc_config_clear(&m_rpc->c, "library.keep", 12)
	                     : fzn_rpc_config_set(&m_rpc->c, "library.keep", 12, v.constData(), (size_t)v.size(), nullptr,
	                                          0, nullptr);
	m_confirm->say(rc != FZN_RPC_OK ? tr("Not changed: %1").arg(QString::fromUtf8(m_rpc->c.error))
	               : words.isEmpty() ? tr("This device keeps no copies by itself; it streams what it plays.")
	                                 : tr("This device keeps a copy of every file of those kinds, fetching each "
	                                      "as the library names it."));
	read_keep();
}

void fzn_library_view::tick_keep(int which, bool on) { m_keep[which]->setChecked(on); }
bool fzn_library_view::keeps(int which) const { return m_keep[which]->isChecked(); }

void fzn_library_view::set_narrow(bool narrow)
{
	m_narrow_pinned = true;
	lay_narrow(narrow);
}

void fzn_library_view::lay_narrow(bool narrow)
{
	m_narrow = narrow;
	for (int c : { 1, 2, 3 })
		m_table->setColumnHidden(c, narrow);
	m_duplicates->set_narrow(narrow);
}

void fzn_library_view::resizeEvent(QResizeEvent *event)
{
	QWidget::resizeEvent(event);
	if (!m_narrow_pinned && fzn_phone_layout(event->size().width()) != m_narrow)
		lay_narrow(!m_narrow);
}

bool fzn_library_view::verify()
{
	const QByteArray root = chosen_root();
	if (root.size() != 32 || !chosen_here(m_table))
		return false;
	if (m_work->running()) {
		say(tr("Other work runs here; wait for it, or stop it."));
		return false;
	}
	/* EVERY SLICE, secs 1490 and 1708, THE PERSON GOING ON, sec 1710: the
	 * node checks a slice a request and says where to go on; "every one
	 * whole" is said only once it says done -- never of a file's start. */
	struct check { QByteArray root; QString name; uint64_t from = 0, checked = 0, dropped = 0; };
	auto st = std::make_shared<check>();
	st->root = root;
	st->name = chosen_name();
	m_stop->setText(tr("Stop checking"));
	m_stop->show();
	m_work->start(
	        [this, st]() {
		        fzn_rpc_blob_scrub_resp_t out;
		        if (fzn_rpc_blob_scrub(&m_rpc->c, (const uint8_t *)st->root.constData(), st->from, &out) != FZN_RPC_OK) {
			        m_stop->hide();
			        say(failed_words(m_rpc));
			        return (int)FZN_WORK_DONE;
		        }
		        st->checked += out.checked;
		        st->dropped += out.dropped;
		        if (!out.done) {
			        if (out.next_index <= st->from) {
				        m_stop->hide();
				        say(tr("The check stopped at piece %1 of %2.").arg(st->from).arg(out.leaf_count));
				        return (int)FZN_WORK_DONE;
			        }
			        st->from = out.next_index;
			        m_status->setText(
			                tr("Checking %1: %2 of %3 pieces...").arg(fzn_own_way(st->name)).arg(st->from).arg(out.leaf_count));
			        return (int)FZN_WORK_MORE;
		        }
		        m_stop->hide();
		        /* A BROKEN PIECE IS DROPPED, to be fetched again: said so. */
		        say(st->dropped ? tr("%1 pieces checked; %2 broken, dropped to be fetched again.")
		                                  .arg(st->checked)
		                                  .arg(st->dropped)
		                        : tr("%1 pieces checked, every one whole.").arg(st->checked));
		        return (int)FZN_WORK_DONE;
	        },
	        [this, st]() {
		        m_stop->hide();
		        say(tr("Stopped checking %1 after %2 pieces.").arg(fzn_own_way(st->name)).arg(st->from));
	        });
	return true;
}

bool fzn_library_view::remove()
{
	const QByteArray root = chosen_root();
	const QString name = chosen_name();
	const bool arriving = chosen_arriving(m_table);
	if (root.size() != 32 || (!chosen_here(m_table) && !arriving))
		return false;
	if (fzn_rpc_file_remove(&m_rpc->c, (const uint8_t *)root.constData()) != FZN_RPC_OK) {
		say(failed_words(m_rpc));
		return false;
	}
	refresh();
	/* OTHER DEVICES' COPIES STAY, so it can be fetched again from one. */
	say(arriving ? tr("Stopped getting %1.").arg(fzn_own_way(name)) : tr("%1 is removed from this device.").arg(fzn_own_way(name)));
	return true;
}

