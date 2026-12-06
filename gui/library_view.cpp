/* The files the catalogue names, as a widget: gui/library_view.h, sec 1131. */
#include "library_view.h"
#include "duplicates_page.h"
#include "plain_label.h"
#include "menu_exec.h"
#include "clock_words.h"
#include "choose_accessible.h"
#include "combo.h"
#include "size_words.h"
#include "keep_place.h"
#include "notice_line.h"
#include "phone_layout.h"

#include "rpc_ask.h"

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
	fzn_name_clear_button(m_find);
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
	m_remove = new QPushButton(tr("Remove"), this);
	m_refresh = new QPushButton(tr("Refresh"), this);
	m_status = fzn_plain_label(this);
	m_status->setWordWrap(true);
	m_detail = fzn_plain_label(this);
	m_detail->setWordWrap(true);
	m_detail->setAccessibleName(tr("Where the chosen file is"));
	m_confirm = new fzn_notice_line(this);
	m_duplicates = new fzn_duplicates_page(m_rpc, this, m_confirm);
	m_keeps = new QCheckBox(tr("This device keeps copies"), this);
	m_keeps->setToolTip(tr("Which of the library's files this device fetches and keeps a copy of by itself"));
	m_keep_panel = new QWidget(this);
	{
		static const char *const words[4] = { QT_TR_NOOP("Music"), QT_TR_NOOP("Video"), QT_TR_NOOP("Photos"),
			                              QT_TR_NOOP("Everything") };
		auto *ticks = new QHBoxLayout(m_keep_panel);

		for (int k = 0; k < 4; k++) {
			m_keep[k] = new QCheckBox(tr(words[k]), m_keep_panel);
			ticks->addWidget(m_keep[k]);
			connect(m_keep[k], &QCheckBox::toggled, [this](bool) { write_keep(); });
		}
		m_keep[0]->setToolTip(tr("Every tune, with its lyrics, tracklist and beatmap"));
		m_keep[3]->setToolTip(tr("Every file of the library"));
		ticks->addStretch(1);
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
	col->addWidget(m_status);

	connect(m_table, &QTableWidget::currentCellChanged,
	        [this](int r, int, int, int) { select(r); });
	/* A SCREEN READER CHOOSES TOO, sec 1423: its double tap only selects. */
	fzn_choose_on_accessible_select(m_table, nullptr);
	connect(m_fetch, &QPushButton::clicked, [this]() { fetch(); });
	connect(m_play_button, &QPushButton::clicked, [this]() { play(); });
	connect(m_verify, &QPushButton::clicked, [this]() { verify(); });
	connect(m_remove, &QPushButton::clicked, [this]() { ask_remove(); });
	connect(m_add, &QPushButton::clicked, [this]() {
		const QStringList paths = QFileDialog::getOpenFileNames(this, tr("Add to the library"));
		if (!paths.isEmpty())
			add_files(paths);
	});
	connect(m_save, &QPushButton::clicked, [this]() {
		const QString path = QFileDialog::getSaveFileName(this, tr("Save the file"), chosen_name());
		if (!path.isEmpty())
			save_to(path);
	});
	/* SHARE: every contact, each contact and group by name, and each share
	 * there is to take back. */
	connect(m_share, &QPushButton::clicked, [this]() {
		fzn_rpc_peer_list_resp_t peers;
		fzn_rpc_group_list_resp_t groups;
		QMenu menu(this);
		size_t i;

		memset(&peers, 0, sizeof peers);
		memset(&groups, 0, sizeof groups);
		menu.addAction(tr("With every contact"))->setData(QString());
		if (fzn_rpc_peer_list(&m_rpc->c, &peers) == FZN_RPC_OK)
			for (i = 0; i < peers.count; i++)
				if (peers.entries[i].state == FZN_RPC_CONTACT_ACTIVE)
					menu.addAction(tr("With %1").arg(QString::fromUtf8(peers.entries[i].name)))
					        ->setData(QString::fromUtf8(peers.entries[i].name));
		if (fzn_rpc_group_list(&m_rpc->c, &groups) == FZN_RPC_OK)
			for (i = 0; i < groups.count; i++) {
				const QString g = QStringLiteral("@") + QString::fromUtf8(groups.entries[i].name,
				                                                          (int)groups.entries[i].name_len);
				menu.addAction(tr("With %1").arg(g))->setData(g);
			}
		free(peers.entries);
		free(groups.entries);
		if (!m_shares.isEmpty()) {
			menu.addSeparator();
			for (const QString &s : m_shares)
				menu.addAction(tr("No longer with %1").arg(s))->setData(QStringLiteral("-") + s);
		}
		QAction *a = fzn_menu_exec(&menu, m_share, m_share->mapToGlobal(QPoint(0, m_share->height())));
		if (!a)
			return;
		const QString to = a->data().toString();
		if (to.startsWith(QLatin1Char('-')))
			unshare(to.mid(1) == tr("every contact") ? QString() : to.mid(1));
		else
			ask_share(to);
	});
	connect(m_refresh, &QPushButton::clicked, [this]() { refresh(); });
	connect(m_find, &QLineEdit::textChanged, [this](const QString &) { apply_filter(); });
	connect(m_kind, QOverload<int>::of(&QComboBox::currentIndexChanged), [this](int) { apply_filter(); });
	select(-1);
}

fzn_library_view::~fzn_library_view() { delete m_rpc; }

int fzn_library_view::add_files(const QStringList &paths)
{
	QMimeDatabase kinds;
	int added = 0;

	for (const QString &path : paths) {
		/* A PHONE'S PICKER GIVES content://, which the node cannot open:
		 * copied first to a private file in this app's cache, which goes
		 * once the node has stored it (sec 1493). */
		const bool picked = path.startsWith(QLatin1String("content:"));
		const QByteArray name = QFileInfo(path).fileName().toUtf8();
		const QString kind = picked ? kinds.mimeTypeForFile(QFileInfo(path).fileName(), QMimeDatabase::MatchExtension).name()
		                            : kinds.mimeTypeForFile(path).name();
		QTemporaryFile staged(QStandardPaths::writableLocation(QStandardPaths::CacheLocation)
		                      + QStringLiteral("/library-add-XXXXXX"));
		fzn_rpc_blob_add_resp_t stored;
		fzn_rpc_library_add_req_t entry;

		if ((size_t)name.size() >= sizeof(entry.name)) {
			/* ITS BEGINNING AND END, not all of it: a name past what the
			 * library keeps is one word no line can wrap, and said whole it
			 * ran past a phone's edge (sec 1705's pass). */
			const QString said = QString::fromUtf8(name);
			say(tr("%1 was not added: its name is longer than the library keeps, %2 bytes.")
			            .arg(said.size() > 40 ? said.left(24) + QStringLiteral("...") + said.right(12) : said)
			            .arg(sizeof(entry.name) - 1));
			break;
		}
		if (picked) {
			QFile from(path);
			if (!from.open(QIODevice::ReadOnly) || !staged.open()) {
				say(tr("%1 was not added: it could not be read.").arg(QString::fromUtf8(name)));
				break;
			}
			while (!from.atEnd()) {
				const QByteArray chunk = from.read(1 << 16);
				if (chunk.isEmpty() || staged.write(chunk) != chunk.size())
					break;
			}
			staged.flush();
		}
		const QByteArray at = (picked ? staged.fileName() : path).toUtf8();

		{
			const QString why = add_stepped(at, QString::fromUtf8(name), &stored);
			if (!why.isEmpty()) {
				say(tr("%1 was not added: %2").arg(QString::fromUtf8(name), why));
				break;
			}
		}
		memset(&entry, 0, sizeof(entry));
		memcpy(entry.root, stored.root, sizeof(entry.root));
		memcpy(entry.content_key, stored.key, sizeof(entry.content_key));
		entry.size = stored.byte_len;
		/* A NAME TOO LONG FOR THE CATALOGUE is refused, not cut short
		 * silently (sec 1493). Checked before the bytes are stored. */
		entry.name_len = (size_t)name.size();
		memcpy(entry.name, name.constData(), entry.name_len);
		/* THE SYSTEM'S NAME FOR ITS KIND, where it has one past "a run of
		 * bytes": the music and photo catalogues sort by it. */
		if (kind != QStringLiteral("application/octet-stream") && kind.size() < (int)sizeof(entry.kind)) {
			entry.kind_len = (size_t)kind.toLatin1().size();
			memcpy(entry.kind, kind.toLatin1().constData(), entry.kind_len);
		}
		if (fzn_rpc_library_add(&m_rpc->c, &entry) != FZN_RPC_OK) {
			say(tr("%1 was stored and not catalogued: %2")
			                          .arg(QString::fromUtf8(name), QString::fromUtf8(fzn_gui_rpc_silent(m_rpc))));
			break;
		}
		added++;
	}
	if (added) {
		const QString said = m_status->text();
		refresh();
		say(added == paths.size() ? tr("Added %n file(s) to the library.", nullptr, added) : said);
	}
	return added;
}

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
		                : e->held_here ? (others ? tr("here, and on %1 other host(s)").arg(others)
		                                       : tr("here"))
		                             : others ? tr("on %1 host(s)").arg(others)
		                                      : tr("nowhere seen");
		if (e->arriving_permille && others)
			where += tr(", from %1 host(s)").arg(others);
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
	m_remove->setEnabled(here);
	/* A QUESTION ABOUT ANOTHER FILE is not left to be answered for this one. */
	m_confirm->say(QString());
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
	const QByteArray root = chosen_root(), where = path.toUtf8();
	fzn_rpc_blob_export_resp_t out;
	const int row = m_table->currentRow();
	if (root.size() != 32 || path.isEmpty() || row < 0)
		return false;
	const bool here = chosen_here(m_table), arriving = m_table->item(row, 0)->data(ROLE_ARRIVING).toBool();
	/* A PHONE'S PICKER GIVES content://, which only the app can open, and
	 * a file still arriving has only its playable part: both read slice
	 * by slice here. */
	if (!here || path.startsWith(QLatin1String("content:")))
		return (here || arriving) && save_slices(root, path);
	/* A PART A REQUEST, sec 1706: one export of a whole file held the node
	 * and this window as long as it took (512 MB, 4.2 s on a server, more
	 * on a phone). Each part continues the file the parts before made, how
	 * much is out said between them, the person's input held until done. */
	uint64_t at = 0, next = 0;
	do {
		if (fzn_rpc_blob_export_part(&m_rpc->c, (const uint8_t *)root.constData(), nullptr, where.constData(),
		                             (size_t)where.size(), at, &next, &out)
		    != FZN_RPC_OK) {
			say(failed_words(m_rpc));
			/* NOTHING HALF-SAVED left at the place chosen. */
			if (at)
				QFile::remove(path);
			return false;
		}
		at = next;
		if (next) {
			m_status->setText(tr("Saving %1: %2 of %3...")
			                          .arg(chosen_name(), fzn_size_words(next), fzn_size_words(out.byte_len)));
			QCoreApplication::processEvents(QEventLoop::ExcludeUserInputEvents);
		}
	} while (next);
	/* PRIVATE, as everything this host keeps is (sec 1493). */
	QFile::setPermissions(path, QFileDevice::ReadOwner | QFileDevice::WriteOwner);
	say(tr("Saved %1 to %2.").arg(fzn_size_words(out.byte_len), path));
	return true;
}

/* How often a file being added is asked after, sec 1707. */
#define ADD_POLL_MS 100u

/* A FILE ADDED A STEP AT A TIME, sec 1707: put in one request, 512 MB
 * held the node 13 s and this window as long. The node takes it in over
 * its rounds; how far it has got is said here as it goes, the person's
 * input held until it is done, the staged copy kept that long. A node
 * that cannot -- one without the verb, or adding another -- is asked the
 * old way. Empty when added, otherwise why not. */
QString fzn_library_view::add_stepped(const QByteArray &at, const QString &name, fzn_rpc_blob_add_resp_t *stored)
{
	fzn_rpc_blob_add_progress_t p;
	uint64_t id = 0;

	if (fzn_rpc_blob_add_begin(&m_rpc->c, at.constData(), (size_t)at.size(), FZN_RPC_BLOB_TIER_PRIVATE, &id) != FZN_RPC_OK)
		return fzn_rpc_blob_add(&m_rpc->c, at.constData(), (size_t)at.size(), FZN_RPC_BLOB_TIER_PRIVATE, stored)
		                       == FZN_RPC_OK
		               ? QString()
		               : QString::fromUtf8(fzn_gui_rpc_silent(m_rpc));
	for (;;) {
		if (fzn_rpc_blob_add_poll(&m_rpc->c, id, &p) != FZN_RPC_OK)
			return QString::fromUtf8(fzn_gui_rpc_silent(m_rpc));
		if (p.state == FZN_RPC_BLOB_ADD_DONE) {
			*stored = p.added;
			return QString();
		}
		if (p.state == FZN_RPC_BLOB_ADD_FAILED)
			return QString::fromUtf8(p.why);
		if (p.state != FZN_RPC_BLOB_ADD_RUNNING && p.state != FZN_RPC_BLOB_ADD_QUEUED)
			return tr("the node let it go before it was added");
		/* WAITING ITS TURN behind another add, sec 1709: its place said. */
		if (p.state == FZN_RPC_BLOB_ADD_QUEUED)
			m_status->setText(tr("Adding %1: waiting, %2 in line...").arg(name).arg(p.place));
		else
			m_status->setText(tr("Adding %1: %2%...").arg(name).arg(p.total ? p.done * 100u / p.total : 0u));
		QCoreApplication::processEvents(QEventLoop::ExcludeUserInputEvents);
		QThread::msleep(ADD_POLL_MS);
	}
}

/* THE PLAYABLE PART, in order from the start, until the read catches the
 * fetch or the file ends. */
bool fzn_library_view::save_slices(const QByteArray &root, const QString &path)
{
	fzn_rpc_library_play_resp_t *slice = new fzn_rpc_library_play_resp_t;
	QFile out(path);
	uint64_t at = 0;
	bool whole = false, ok = true;

	if (!out.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
		say(tr("%1 could not be written: %2").arg(path, out.errorString()));
		delete slice;
		return false;
	}
	if (!path.startsWith(QLatin1String("content:")))
		out.setPermissions(QFileDevice::ReadOwner | QFileDevice::WriteOwner);
	for (;;) {
		if (fzn_rpc_library_play(&m_rpc->c, (const uint8_t *)root.constData(), at, FZN_RPC_LIBRARY_PLAY_MAX_SLICE,
		                         slice)
		    != FZN_RPC_OK) {
			say(failed_words(m_rpc));
			ok = false;
			break;
		}
		if (slice->data_len && out.write((const char *)slice->data, (qint64)slice->data_len) != (qint64)slice->data_len) {
			say(tr("%1 could not be written: %2").arg(path, out.errorString()));
			ok = false;
			break;
		}
		at += slice->data_len;
		if (slice->underrun || !slice->data_len) {
			whole = !slice->underrun && slice->complete;
			break;
		}
		/* HOW MUCH IS SAVED, slice by slice (sec 1705: long work seen): a
		 * film is thousands of slices, and the window stood frozen through
		 * them. Painted again with the count; the person's input held
		 * until it is done. Not the host's notice: a count, not an act. */
		m_status->setText(tr("Saving %1: %2 so far...").arg(chosen_name(), fzn_size_words(at)));
		QCoreApplication::processEvents(QEventLoop::ExcludeUserInputEvents);
	}
	out.close();
	delete slice;
	if (!ok)
		return false;
	if (!at) {
		say(tr("Nothing of %1 has arrived to save yet.").arg(chosen_name()));
		return false;
	}
	say(whole ? tr("Saved %1 to %2.").arg(fzn_size_words(at), path)
	          : tr("Saved the %1 that has arrived to %2; the rest is still coming.").arg(fzn_size_words(at), path));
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
			fzn_rpc_sibling_list_resp_t *siblings = new fzn_rpc_sibling_list_resp_t;
			QStringList names;

			memset(siblings, 0, sizeof(*siblings));
			const bool known = fzn_rpc_sibling_list(&m_rpc->c, siblings) == FZN_RPC_OK;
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
	if (fzn_rpc_config_get(&m_rpc->c, "library.keep", 12, &got) == FZN_RPC_OK)
		words = QString::fromUtf8(got.value, (int)got.value_len).split(QLatin1Char(' '), Qt::SkipEmptyParts);
	m_keep_reading = true;
	for (int k = 0; k < 4; k++)
		m_keep[k]->setChecked(words.contains(QString::fromLatin1(keep_words[k])));
	for (int k = 0; k < 3; k++)
		m_keep[k]->setEnabled(!m_keep[3]->isChecked());
	m_keep_reading = false;
}

void fzn_library_view::write_keep()
{
	QStringList words;
	int rc;

	if (m_keep_reading)
		return;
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
	fzn_rpc_blob_scrub_resp_t out;
	uint64_t from = 0, checked = 0, dropped = 0;
	if (root.size() != 32 || !chosen_here(m_table))
		return false;
	/* EVERY SLICE, sec 1490: the client answers a slice and where to go
	 * on. fuzznetd checks a whole file in one, but "every one whole" is
	 * said only once the answer says done -- never of a file's start. */
	for (;;) {
		if (fzn_rpc_blob_scrub(&m_rpc->c, (const uint8_t *)root.constData(), from, &out) != FZN_RPC_OK) {
			say(failed_words(m_rpc));
			return false;
		}
		checked += out.checked;
		dropped += out.dropped;
		if (out.done)
			break;
		if (out.next_index <= from) {
			say(tr("The check stopped at piece %1 of %2.").arg(from).arg(out.leaf_count));
			return false;
		}
		from = out.next_index;
		/* HOW FAR, between slices (sec 1708), the person's input held. */
		m_status->setText(tr("Checking %1: %2 of %3 pieces...").arg(chosen_name()).arg(from).arg(out.leaf_count));
		QCoreApplication::processEvents(QEventLoop::ExcludeUserInputEvents);
	}
	/* A BROKEN PIECE IS DROPPED, to be fetched again: said so. */
	say(dropped ? tr("%1 pieces checked; %2 broken, dropped to be fetched again.")
	                                    .arg(checked)
	                                    .arg(dropped)
	                          : tr("%1 pieces checked, every one whole.").arg(checked));
	return true;
}

bool fzn_library_view::remove()
{
	const QByteArray root = chosen_root();
	const QString name = chosen_name();
	if (root.size() != 32 || !chosen_here(m_table))
		return false;
	if (fzn_rpc_file_remove(&m_rpc->c, (const uint8_t *)root.constData()) != FZN_RPC_OK) {
		say(failed_words(m_rpc));
		return false;
	}
	refresh();
	/* OTHER DEVICES' COPIES STAY, so it can be fetched again from one. */
	say(tr("%1 is removed from this device.").arg(name));
	return true;
}

