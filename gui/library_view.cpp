/* The files the catalogue names, as a widget: gui/library_view.h, sec 1131. */
#include "library_view.h"
#include "compact.h"
#include "count_words.h"
#include "long_work.h"

#include <memory>
#include "duplicates_page.h"
#include "plain_label.h"
#include "menu_exec.h"
#include "clock_words.h"
#include <qtkit/qtkit_sheet.h>
#include "combo.h"
#include "size_words.h"
#include "keep_place.h"
#include "notice_line.h"
#include "phone_layout.h"
#include "open_way.h"
#include "staged_file.h"

#include "rpc_ask.h"

/* A FINDER'S KEYS INTO ITS LIST, sec 1975. */
#include <qtkit/qtkit_list.h>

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
    : QWidget(parent), m_rpc(new fzn_gui_rpc)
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
	fzn_compact_rows(m_table);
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
	m_detail = fzn_plain_label(this);
	m_detail->setWordWrap(true);
	m_detail->setAccessibleName(tr("Where the chosen file is"));
	m_confirm = new fzn_notice_line(this);
	m_duplicates = new fzn_duplicates_page(m_rpc, this, m_confirm);
	/* A PAGE OF THIS VIEW here, whose margin it has; a window's elsewhere. */
	fzn_no_margins(m_duplicates->layout());
	m_keeps = new QCheckBox(tr("This device keeps copies"), this);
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
			m_keep[k] = new QCheckBox(tr(words[k]), m_keep_panel);
			ticks->addWidget(m_keep[k]);
			connect(m_keep[k], &QCheckBox::toggled, [this](bool) { write_keep(); });
		}
		m_keep[0]->setToolTip(tr("Every tune, with its lyrics, tracklist and beatmap"));
		m_keep[3]->setToolTip(tr("Every file of the library"));
		ticks->addStretch(1);
		m_keep_weigh = fzn_plain_label(m_keep_panel);
		m_keep_weigh->setWordWrap(true);
		m_keep_weigh->setAccessibleName(tr("What keeping copies would fetch"));
		m_keep_weigh->hide();
		both->addWidget(m_keep_weigh);
	}
	m_keep_panel->hide();
	connect(m_keeps, &QCheckBox::toggled, [this](bool on) { m_keep_panel->setVisible(on); });
	m_duplicates->hide();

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
	col->addWidget(m_table, 1);
	col->addWidget(m_duplicates, 1);
	col->addLayout(row);
	col->addLayout(more);
	col->addLayout(care);
	col->addWidget(m_keeps);
	col->addWidget(m_keep_panel);
	col->addWidget(m_confirm);
	col->addWidget(m_detail);
	/* LONG WORK'S STOP, beside what it says (sec 1710): shown while it runs. */
	m_work = new fzn_long_work(this);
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
		fzn_rpc_peer_list_resp_t peers;
		fzn_rpc_group_list_resp_t groups;
		QMenu menu(this);
		size_t i;

		/* THE FILE CHOSEN WHEN SHARE WAS PRESSED, sec 2025, as Save's. */
		const QByteArray root = chosen_root();
		const QString name = chosen_name();

		memset(&peers, 0, sizeof peers);
		memset(&groups, 0, sizeof groups);
		/* ANOTHER PROGRAM, through the host's share sheet (sec 1991), where
		 * the host gave a way: the person's contacts are below it. */
		if (fzn_can_open_file(FZN_OPEN_SHARE))
			menu.addAction(fzn_open_words(FZN_OPEN_SHARE))->setData(QStringLiteral("!app"));
		menu.addAction(tr("With every contact"))->setData(QString());
		if (fzn_rpc_peer_list(&m_rpc->c, &peers) == FZN_RPC_OK)
			for (i = 0; i < peers.count; i++)
				if (peers.entries[i].state == FZN_RPC_CONTACT_ACTIVE)
					/* A `&` IN A NAME SHOWN, sec 2037: a menu reads one as its
					 * key's mark, and "Tom & Jo" showed as "Tom  Jo". */
					menu.addAction(tr("With %1").arg(QString::fromUtf8(peers.entries[i].name).replace(QLatin1Char('&'), QStringLiteral("&&"))))
					        ->setData(QString::fromUtf8(peers.entries[i].name));
		if (fzn_rpc_group_list(&m_rpc->c, &groups) == FZN_RPC_OK)
			for (i = 0; i < groups.count; i++) {
				const QString g = QStringLiteral("@") + QString::fromUtf8(groups.entries[i].name,
				                                                          (int)groups.entries[i].name_len);
				menu.addAction(tr("With %1").arg(QString(g).replace(QLatin1Char('&'), QStringLiteral("&&"))))->setData(g);
			}
		free(peers.entries);
		free(groups.entries);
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
	connect(m_kind, QOverload<int>::of(&QComboBox::currentIndexChanged), [this](int) { apply_filter(); });
	select(-1);
}

/* FILES TAKEN IN WHILE THE PERSON GOES ON, sec 1710: a file after another,
 * each a few short steps -- its copy staged a chunk at a time where a
 * phone's picker gave it, its put begun, asked after until done, then
 * catalogued -- run from the event loop. */
struct add_job {
	QStringList paths;
	int at = 0, added = 0, phase = 0;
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

int fzn_library_view::add_step()
{
	add_job *j = m_adding;
	fzn_rpc_blob_add_progress_t p;
	fzn_rpc_library_add_req_t entry;

	/* ENDED: a failure said where it came, or every file taken. */
	auto end = [this, j](const QString &why) {
		const int added = j->added, of = (int)j->paths.size();
		m_stop->hide();
		if (added)
			refresh();
		say(why.isEmpty() ? tr("Added %1 to the library.").arg(fzn_count_words(added, "file", "files"))
		                  : tr("%1 was not added: %2").arg(j->name, why));
		(void)of;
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
			m_status->setText(tr("Adding %1: copying, %2...").arg(j->name, fzn_size_words((uint64_t)j->staged->size())));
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
		return FZN_WORK_WAIT;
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
			m_status->setText(tr("Adding %1: waiting, %2 in line...").arg(j->name).arg(p.place));
		else
			m_status->setText(tr("Adding %1: %2%...").arg(j->name).arg(p.total ? p.done * 100u / p.total : 0u));
		return FZN_WORK_WAIT;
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
		if (fzn_rpc_library_add(&m_rpc->c, &entry) != FZN_RPC_OK) {
			m_stop->hide();
			if (j->added)
				refresh();
			say(tr("%1 was stored and not catalogued: %2").arg(j->name, QString::fromUtf8(fzn_gui_rpc_silent(m_rpc))));
			return FZN_WORK_DONE;
		}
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
	say(tr("Stopped adding %1; %2 added before it.").arg(j->name, fzn_count_words(j->added, "file", "files")));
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

void fzn_library_view::read_duplicates()
{
	struct duplicates_read d = { &m_trump_of, &m_found_by };
	size_t from = 0, total = 0;

	m_trump_of.clear();
	m_found_by.clear();
	do {
		size_t next = 0;

		if (fzn_rpc_library_duplicates(&m_rpc->c, from, &total, &next, one_group, &d) != FZN_RPC_OK
		    || next <= from)
			break;
		from = next;
	} while (from < total);
}

bool fzn_library_view::refresh()
{
	fzn_rpc_library_list_all_t all;
	size_t i;
	fzn_keep_answer answer(m_status);

	memset(&all, 0, sizeof all);
	if (fzn_rpc_library_list(&m_rpc->c, &all) != FZN_RPC_OK) {
		m_status->setText(failed_words(m_rpc));
		fzn_keep_answer::said(m_status);
		fzn_rpc_library_list_release(&all);
		return m_rpc->c.answered;
	}
	/* THE PERSON'S PLACE AND THEIR LAST ANSWER, kept across the refill
	 * (sec 1225). */
	fzn_keep_place place(m_table, 0, ROLE_ROOT);
	m_table->setRowCount((int)all.count);
	for (i = 0; i < all.count; i++) {
		const fzn_rpc_library_list_entry_t *e = &all.entries[i];
		/* HERE IS THE BYTES ON THIS HOST; the others are claims. */
		const unsigned others = e->holders - (e->held_here && e->holders ? 1u : 0u);
		QString where = e->arriving_permille
		                        ? tr("arriving, %1%").arg(e->arriving_permille / 10u)
		                : e->held_here ? (others ? tr("here, and on %1").arg(fzn_count_words(others, "other host", "other hosts"))
		                                       : tr("here"))
		                             : others ? tr("on %1").arg(fzn_count_words(others, "host", "hosts"))
		                                      : tr("nowhere seen");
		if (e->arriving_permille && others)
			where += tr(", from %1").arg(fzn_count_words(others, "host", "hosts"));
		m_table->setItem((int)i, 0, new QTableWidgetItem(words(e->name, e->name_len)));
		m_table->setItem((int)i, 1, new QTableWidgetItem(words(e->kind, e->kind_len)));
		/* A SIZE ONLY WHERE ONE IS KNOWN: the catalogue names none, and a
		 * file not held here has no bytes here to measure. */
		m_table->setItem((int)i, 2, new QTableWidgetItem(e->size ? fzn_size_words(e->size) : QString()));
		m_table->setItem((int)i, 3, new QTableWidgetItem(length_words(e->duration_ms)));
		m_table->setItem((int)i, 4, new QTableWidgetItem(where));
		m_table->item((int)i, 0)->setData(ROLE_ROOT, QByteArray((const char *)e->root, 32));
		m_table->item((int)i, 0)->setData(ROLE_HERE, (bool)e->held_here);
		m_table->item((int)i, 0)->setData(ROLE_ARRIVING, e->arriving_permille != 0);
	}
	m_status->setText(all.count ? QString() : tr("The library is empty."));
	m_filter_said.clear();
	fzn_rpc_library_list_release(&all);
	read_duplicates();
	read_keep();
	/* THE KINDS THE FILES HAVE NOW, the one chosen kept while a file has it. */
	{
		const QString chosen = m_kind->currentData().toString();
		QStringList found;

		for (int r = 0; r < m_table->rowCount(); r++) {
			const QString k = m_table->item(r, 1)->text();
			if (!k.isEmpty() && !found.contains(k))
				found << k;
		}
		found.sort();
		m_kind->blockSignals(true);
		m_kind->clear();
		m_kind->addItem(tr("Every kind"), QString());
		/* THE DUPLICATES, sec 1704: the same picture, tune or video held as
		 * other bytes -- their page, its progress and its choices -- offered
		 * wherever the node looks for them, found or not. */
		{
			fzn_rpc_duplicates_said_t said;

			if (fzn_rpc_library_duplicates_said(&m_rpc->c, &said) == FZN_RPC_OK)
				m_kind->addItem(m_trump_of.isEmpty() ? tr("Duplicates") : tr("Duplicates (%1)").arg(said.groups),
				                QStringLiteral("duplicates:"));
		}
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
				m_kind->addItem(f == QLatin1String("audio")   ? tr("Every audio kind")
				                : f == QLatin1String("video") ? tr("Every video kind")
				                : f == QLatin1String("image") ? tr("Every picture kind")
				                                              : tr("Every %1 kind").arg(f),
				                f + QStringLiteral("/*"));
		}
		for (const QString &k : found)
			m_kind->addItem(k, k);
		m_kind->setCurrentIndex(qMax(0, m_kind->findData(chosen)));
		m_kind->blockSignals(false);
	}
	select(place.restore());
	apply_filter();
	answer.restore();
	return true;
}

/* EACH FILE SHOWN OR HIDDEN by what is being found, and said: how many of
 * how many, or that none matches. */
/* THE PAGE IN THE TABLE'S PLACE: the file's own acts and the find box
 * give way, the kind chooser stays to go back. */
void fzn_library_view::show_duplicates(bool shown)
{
	const std::initializer_list<QWidget *> acts = { m_table, m_find,   m_play_button, m_fetch,  m_add,
		                                        m_share, m_save,   m_verify,      m_remove, m_detail,
		                                        m_keeps };

	if (shown == m_duplicates->isHidden()) {
		for (QWidget *w : acts)
			w->setVisible(!shown);
	}
	m_duplicates->setVisible(shown);
	m_keep_panel->setVisible(!shown && m_keeps->isChecked());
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

void fzn_library_view::apply_filter()
{
	const QString text = m_find->text().trimmed();
	const QString kind = m_kind->currentData().toString();
	int shown = 0, r;

	show_duplicates(kind == QLatin1String("duplicates:"));
	/* THE PAGE SAYS ITS OWN: no count of files shown under it. */
	if (kind == QLatin1String("duplicates:")) {
		if (!m_filter_said.isEmpty() && m_status->text() == m_filter_said)
			m_status->clear();
		m_filter_said.clear();
		return;
	}
	for (r = 0; r < m_table->rowCount(); r++) {
		const QString name = m_table->item(r, 0)->text();
		const QString k = m_table->item(r, 1)->text();
		const bool duplicates = kind == QLatin1String("duplicates:");
		const bool show = (text.isEmpty() || name.contains(text, Qt::CaseInsensitive)
		                   || k.contains(text, Qt::CaseInsensitive))
		                  && (kind.isEmpty() || k == kind
		                      || (duplicates && m_trump_of.contains(m_table->item(r, 0)->data(ROLE_ROOT).toByteArray()))
		                      || (kind.endsWith(QLatin1String("/*")) && k.startsWith(kind.chopped(1))));

		m_table->setRowHidden(r, !show);
		shown += show ? 1 : 0;
	}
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
		return;
	}
	if (!m_table->rowCount())
		return;
	m_filter_said = shown ? tr("%1 of %2 files shown.").arg(shown).arg(m_table->rowCount())
	                      : tr("No file matches.");
	m_status->setText(m_filter_said);
}

void fzn_library_view::set_find(const QString &text) { m_find->setText(text); }

void fzn_library_view::set_kind(const QString &kind)
{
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
	say(tr("Asked for %1. It arrives in the background.").arg(m_table->item(row, 0)->text()));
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
	say(tr("%1 is no longer listed; nothing was done with it.").arg(name));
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
	say(to.isEmpty() ? tr("%1 is shared with every contact.").arg(chosen_name())
	                               : tr("%1 is shared with %2.").arg(chosen_name(), to));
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
	say(to.isEmpty() ? tr("%1 is no longer shared with every contact.").arg(chosen_name())
	                               : tr("%1 is no longer shared with %2.").arg(chosen_name(), to));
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
			                                  .arg(st->name, fzn_size_words(next), fzn_size_words(out.byte_len)));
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
		        say(st->how ? tr("Stopped getting %1 ready to open; nothing was kept.").arg(st->name)
		                    : tr("Stopped saving %1; nothing was kept.").arg(st->name));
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
	            .arg(name));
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
		say(tr("%1 could not be opened: no room for a copy of it here.").arg(name));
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
			            .arg(m_open_name));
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
		say(how == FZN_OPEN_SHARE ? tr("%1 handed on to share.").arg(name) : tr("Opened %1.").arg(name));
	else
		say(how == FZN_OPEN_SHARE ? tr("Nothing here took %1 to share.").arg(name)
		                          : tr("Nothing here opens %1; save it instead.").arg(name));
}

/* THE PLAYABLE PART, in order from the start, until the read catches the
 * fetch or the file ends -- a slice a step, the person going on (sec
 * 1710). */
bool fzn_library_view::save_slices(const QByteArray &root, const QString &path)
{
	struct slices {
		QByteArray root;
		QString path, name;
		QFile out;
		fzn_rpc_library_play_resp_t slice;
		uint64_t at = 0;
	};
	auto st = std::make_shared<slices>();
	st->root = root;
	st->path = path;
	st->name = chosen_name();
	st->out.setFileName(path);
	if (!fzn_open_picked(st->out, QIODevice::WriteOnly | QIODevice::Truncate)) {
		say(tr("%1 could not be written: %2").arg(fzn_picked_shown(path), st->out.errorString()));
		return false;
	}
	if (!path.startsWith(QLatin1String("content:")))
		st->out.setPermissions(QFileDevice::ReadOwner | QFileDevice::WriteOwner);
	m_stop->setText(tr("Stop saving"));
	m_stop->show();
	m_work->start(
	        [this, st]() {
		        fzn_rpc_library_play_resp_t *slice = &st->slice;
		        auto ended = [this, st](const QString &said) {
			        st->out.close();
			        m_stop->hide();
			        say(said);
			        return (int)FZN_WORK_DONE;
		        };
		        if (fzn_rpc_library_play(&m_rpc->c, (const uint8_t *)st->root.constData(), st->at,
		                                 FZN_RPC_LIBRARY_PLAY_MAX_SLICE, slice)
		            != FZN_RPC_OK)
			        return ended(failed_words(m_rpc));
		        if (slice->data_len
		            && st->out.write((const char *)slice->data, (qint64)slice->data_len) != (qint64)slice->data_len)
			        return ended(tr("%1 could not be written: %2").arg(fzn_picked_shown(st->path), st->out.errorString()));
		        st->at += slice->data_len;
		        if (slice->underrun || !slice->data_len) {
			        const bool whole = !slice->underrun && slice->complete;
			        if (!st->at)
				        return ended(tr("Nothing of %1 has arrived to save yet.").arg(st->name));
			        return ended(whole ? tr("Saved %1 to %2.").arg(fzn_size_words(st->at), st->path)
			                           : tr("Saved the %1 that has arrived to %2; the rest is still coming.")
			                                     .arg(fzn_size_words(st->at), st->path));
		        }
		        /* HOW MUCH IS SAVED, slice by slice (sec 1705): in its own
		         * status, not the host's notice -- a count, not an act. */
		        m_status->setText(tr("Saving %1: %2 so far...").arg(st->name, fzn_size_words(st->at)));
		        return (int)FZN_WORK_MORE;
	        },
	        [this, st]() {
		        st->out.close();
		        st->out.remove();
		        m_stop->hide();
		        say(tr("Stopped saving %1; nothing was kept.").arg(st->name));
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
		m_confirm->offer(tr("Stop getting %1? What has arrived is let go.").arg(chosen_name()),
		                 tr("Stop"), [this]() { (void)remove(); });
		return;
	}
	if (!chosen_here(m_table))
		return;
	m_confirm->offer(tr("Remove this device's copy of %1? Other hosts keep theirs.").arg(chosen_name()),
	                 tr("Remove"), [this]() { (void)remove(); });
}

void fzn_library_view::ask_share(const QString &to)
{
	if (!chosen_here(m_table))
		return;
	m_confirm->offer(to.isEmpty() ? tr("Share %1 with every contact?").arg(chosen_name())
	                              : tr("Share %1 with %2?").arg(chosen_name(), to),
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
		uint8_t prefix[16][8];
		size_t n = 0, total = 0;
		int claimed_here = 0;

		if (fzn_rpc_library_holders(&m_rpc->c, (const uint8_t *)root.constData(), prefix, 16, &n, &total,
		                            &claimed_here)
		    == FZN_RPC_OK) {
			fzn_gui_siblings *siblings = new fzn_gui_siblings;
			QStringList names;

			const bool known = fzn_gui_sibling_list(&m_rpc->c, siblings) == FZN_RPC_OK;
			if (claimed_here || chosen_here(m_table))
				names << tr("this host");
			for (size_t i = 0; i < n; i++) {
				QString name;
				for (size_t k = 0; known && k < siblings->count && name.isEmpty(); k++)
					if (!memcmp(siblings->entries[k].host_pubkey, prefix[i], 8))
						name = QString::fromUtf8(siblings->entries[k].name, (int)siblings->entries[k].name_len);
				names << (name.isEmpty() ? tr("a host %1").arg(QString::fromLatin1(QByteArray((const char *)prefix[i], 4).toHex()))
				                         : name);
			}
			const size_t listed = n + (claimed_here ? 1u : 0u);
			if (total > listed)
				names << tr("%n more", nullptr, (int)(total - listed));
			if (!names.isEmpty())
				said << tr("Held by %1.").arg(names.join(QStringLiteral(", ")));
			delete siblings;
		}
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
 * its class this device does not hold. A node that cannot say leaves the line out. */
void fzn_library_view::weigh_keep()
{
	QStringList said;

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

void fzn_library_view::write_keep()
{
	QStringList words;
	int rc;

	if (m_keep_reading)
		return;
	if (m_keep_unread) {
		m_confirm->say(tr("Not changed: what this device keeps could not be read, so a tick would write over it."));
		read_keep();
		return;
	}
	for (int k = 0; k < 4; k++)
		if (m_keep[k]->isChecked())
			words << QString::fromLatin1(keep_words[k]);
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
			                tr("Checking %1: %2 of %3 pieces...").arg(st->name).arg(st->from).arg(out.leaf_count));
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
		        say(tr("Stopped checking %1 after %2 pieces.").arg(st->name).arg(st->from));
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
	say(arriving ? tr("Stopped getting %1.").arg(name) : tr("%1 is removed from this device.").arg(name));
	return true;
}

