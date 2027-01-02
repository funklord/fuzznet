/* Choosing a sticker, and keeping packs: gui/sticker_picker_view.h, sec 1141. */
#include "sticker_picker_view.h"
#include "tab_as_read.h"
#include "type_here.h"
#include "compact.h"
#include "count_words.h"
#include "staged_file.h"
#include "plain_label.h"
#include <qtkit/qtkit_announce.h>
#include <qtkit/qtkit_field.h>
#include <qtkit/qtkit_sheet.h>

#include "rpc_ask.h"
#include "sticker_render.h"
#include "own_way.h"

#include <qtkit/qtkit_activity.h>
#include <qtkit/qtkit_list.h>
#include <qtkit/qtkit_plain.h>

extern "C" {
#include "../hex/hex.h"
#include "../local/rpc_encoding.h"
#include "../sticker/pack.h"
}

#include <QBoxLayout>
#include <QByteArray>
#include <QDateTime>
#include <QEventLoop>
#include <QFileDialog>
#include <QHBoxLayout>
#include <QIcon>
#include <QLineEdit>
#include <QImage>
#include <QLabel>
#include <QListWidget>
#include <QPixmap>
#include <QPointer>
#include <QPushButton>
#include <QSignalBlocker>
#include <QHash>
#include <QTabWidget>
#include <QElapsedTimer>
#include <QTemporaryDir>
#include <QTimer>
#include <QVBoxLayout>

#include <stdlib.h>
#include <string.h>

/* The most of a rendition read to draw: a thumbnail is a few KB. */
#define ART_MAX (256u * 1024u)

/* A STICKER'S ITEM carries its pack and id, to ask its reference by. */
#define ROLE_PACK (Qt::UserRole)
#define ROLE_ID (Qt::UserRole + 1)
#define ROLE_DRAWN (Qt::UserRole + 2)
/* THE CHARACTERS ITS WORDS MAY RUN TO, 0 for a sticker with no box (sec 1296). */
#define ROLE_LIMIT (Qt::UserRole + 3)
#define ROLE_DESCRIPTION (Qt::UserRole + 4)
#define ROLE_FLAGS (Qt::UserRole + 5)
/* WHAT MOVES, sec 1322: its art and format, kept to play when touched. */
#define ROLE_MOVING (Qt::UserRole + 6)
#define ROLE_MOVING_FORMAT (Qt::UserRole + 7)
/* Whether its art was looked for (sec 1547). */
#define ROLE_ART_TRIED (Qt::UserRole + 20)

/* A LOOP AND HOW MANY, and a frame's time: as the log plays (sec 1300). */
#define PLAY_LOOP_MS 2000
#define PLAY_LOOPS 3
#define PLAY_FRAME_MS 40

/* HOW LONG THE PICTURES ASKED FOR IN ONE GO may hold the window. */
#define DRAW_MS 50

struct fzn_sticker_picker_view::drawings {
	struct one {
		QIcon icon;
		QByteArray moving; /* its bytes, where it moves */
		uint8_t format;
	};
	QHash<QByteArray, QHash<quint64, one>> at; /* by pack, then id */
};

struct fzn_sticker_picker_view::sounds {
	QElapsedTimer playing_for;
	QIcon still;
	QTemporaryDir dir;
	QHash<QString, QString> at; /* "PACK/ID" to the file written */
};

static QString failed_words(const fzn_gui_rpc *r)
{
	return QString::fromUtf8(fzn_gui_rpc_silent(r));
}

static QString said(const char *text, size_t len)
{
	char shown[4u * 129u + 1u];
	fzn_rpc_tty_escape(text, len, shown, sizeof shown);
	return QString::fromUtf8(shown);
}

fzn_sticker_picker_view::fzn_sticker_picker_view(fzn_notebook_view_ask_t ask, void *ask_ctx,
                                                 QWidget *parent)
    : QWidget(parent), m_rpc(new fzn_gui_rpc), m_sounds(new sounds), m_drawings(new drawings)
{
	fzn_gui_rpc_init(m_rpc, ask, ask_ctx);

	m_tabs = new QTabWidget(this);
	m_draw = new QTimer(this);
	m_draw->setSingleShot(true);
	connect(m_draw, &QTimer::timeout, [this]() { (void)draw_shown(); });
	connect(m_tabs, &QTabWidget::currentChanged, [this](int) { (void)draw_shown(); });
	m_tabs->setAccessibleName(tr("Sticker packs"));
	/* FINDING A STICKER, sec 1298: by the words its pack gives it, every
	 * kept pack at once, as the suggestion row matches a line being typed
	 * (sec 1272). The stickers found stand in place of the tabs. */
	m_find = new QLineEdit(this);
	m_find->setPlaceholderText(tr("Find a sticker"));
	m_find->setAccessibleName(tr("Find a sticker by its words"));
	m_find->setClearButtonEnabled(true);
	qtkit_name_clear_button(m_find);
	m_found = new QListWidget(this);
	m_found->setViewMode(QListView::IconMode);
	m_found->setIconSize(QSize(64, 64));
	m_found->setResizeMode(QListView::Adjust);
	m_found->setWordWrap(true);
	m_found->setAccessibleName(tr("Stickers found"));
	m_found->hide();
	m_keep = new QPushButton(tr("Add sticker packs"), this);
	m_keep->setAccessibleName(tr("Keep sticker packs from files"));
	m_refresh = new QPushButton(tr("Refresh"), this);
	/* LETTING A PACK GO, sec 1298: the pack on show, from every host of
	 * this user; kept again from any line that carries one of its stickers. */
	m_forget = new QPushButton(tr("Let go"), this);
	m_forget->setAccessibleName(tr("Let the sticker pack on show go"));
	/* SAVED AS A FILE (sec 1562), to hand to someone or keep elsewhere. */
	m_save = new QPushButton(tr("Save to a file"), this);
	m_save->setAccessibleName(tr("Save the sticker pack on show to a file"));
	m_status = fzn_plain_label(this);
	m_status->setWordWrap(true);
	/* HEARD TOO, sec 2450, by who cannot see it change. */
	qtkit_announce_changes(m_status);

	/* TWO ROWS of acts, so a 320 px screen holds them (sec 1562): what
	 * comes in above, what the pack on show does below. */
	auto *row = new QHBoxLayout;
	row->addWidget(m_keep);
	row->addWidget(m_refresh);
	row->addStretch(1);
	auto *pack_row = new QHBoxLayout;
	pack_row->addWidget(m_forget);
	pack_row->addWidget(m_save);
	pack_row->addStretch(1);
	auto *col = new QVBoxLayout(this);
	col->addWidget(m_find);
	col->addWidget(m_tabs, 1);
	col->addWidget(m_found, 1);
	col->addLayout(row);
	col->addLayout(pack_row);
	col->addWidget(m_status);

	connect(m_keep, &QPushButton::clicked, [this]() {
		if (m_add_packs)
			m_add_packs();
		else
			keep_files(QStringList());
	});
	connect(m_refresh, &QPushButton::clicked, [this]() { refresh(); });
	connect(m_find, &QLineEdit::textChanged, [this](const QString &text) { set_find(text); });
	connect(m_found, &QListWidget::itemActivated, [this](QListWidgetItem *item) { pick_item(item); });
	/* A FINDER'S KEYS, sec 1975: Down into what was found, Return picks the first. */
	qtkit_find_by_keys(m_find, m_found, [this](const QModelIndex &at) { pick_item(m_found->item(at.row())); });
	/* A SCREEN READER PICKS TOO, sec 1423: its double tap only selects, and
	 * is the one gesture it has, so it sends as activation does. */
	qtkit_choose_by_screen_reader(m_found, [this](const QModelIndex &at) { pick_item(m_found->item(at.row())); });
	connect(m_found, &QListWidget::itemClicked, [this](QListWidgetItem *item) { clicked(item); });
	connect(m_save, &QPushButton::clicked, [this]() {
		const int at = pack_of_tab(m_tabs->currentIndex());

		if (at < 0)
			return;
		/* THE PACK BY ITS ROOT, sec 2025: by its place, a refresh while the
		 * dialog was open saved whichever pack had come to that place. */
		const QByteArray root = pack_list(at) ? pack_list(at)->property("pack").toByteArray() : QByteArray();
		const QString name = m_tabs->tabText(m_tabs->currentIndex());
		const QString path = QFileDialog::getSaveFileName(this, tr("Save sticker pack"), name + QStringLiteral(".fzs"),
		                                                  qtkit_name_filter(tr("Sticker packs (*.fzs)")));
		if (path.isEmpty())
			return;
		const int now = pack_of_root(root);
		if (now < 0)
			say(tr("%1 is no longer among your stickers; it was not saved.").arg(fzn_own_way(name)));
		else
			(void)save_pack(now, path);
	});
	connect(m_forget, &QPushButton::clicked, [this]() {
		const int at = pack_of_tab(m_tabs->currentIndex());

		if (at < 0)
			return;
		/* ASKED BY PRESSING AGAIN (sec 1515), within ten seconds, as the
		 * conversations list's deletions are: a message box was a second
		 * window, the abort under TalkBack. */
		/* ARMED FOR THE PACK, BY ITS ROOT (sec 2025): by its place, a
		 * refresh that put another pack there let that one go at one
		 * press. */
		const QByteArray root = pack_list(at) ? pack_list(at)->property("pack").toByteArray() : QByteArray();
		const qint64 now = QDateTime::currentSecsSinceEpoch();
		if (root.isEmpty() || m_forget_armed != root || now > m_forget_armed_at + 10) {
			m_forget_armed = root;
			m_forget_armed_at = now;
			say(tr("Press Let go again to let %1 go from your stickers. You can keep it again "
			                     "from any message that carries one of its stickers.")
			                          .arg(m_tabs->tabText(m_tabs->indexOf(pack_list(at)))));
			return;
		}
		m_forget_armed.clear();
		forget(at);
	});
	say(tr("No sticker packs kept yet."));
	m_play = new QTimer(this);
	m_play->setInterval(PLAY_FRAME_MS);
	connect(m_play, &QTimer::timeout, [this]() { play_frame(); });
	fzn_tab_as_read(this);
}

fzn_sticker_picker_view::~fzn_sticker_picker_view()
{
	delete m_sounds;
	delete m_drawings;
	delete m_rpc;
}

void fzn_sticker_picker_view::on_sound(std::function<void(const QString &)> play) { m_sound = std::move(play); }

void fzn_sticker_picker_view::on_add_packs(std::function<void()> add) { m_add_packs = std::move(add); }

void fzn_sticker_picker_view::set_click_sends(bool on) { m_click_sends = on; }

void fzn_sticker_picker_view::on_picked(std::function<void()> picked) { m_picked = std::move(picked); }

void fzn_sticker_picker_view::clicked(QListWidgetItem *item)
{
	play(item);
	sound(item);
	if (m_click_sends)
		(void)pick_item(item);
}

void fzn_sticker_picker_view::on_pick_words(
        std::function<void(const QByteArray &pack, quint64 id, int limit, const QString &what)> pick)
{
	m_pick_words = std::move(pick);
}

void fzn_sticker_picker_view::on_words(std::function<bool(const QString &, int, QString *)> ask)
{
	m_words = std::move(ask);
}

void fzn_sticker_picker_view::on_pick(std::function<void(const QString &)> pick) { m_pick = pick; }

/* THE SHOWN TAB'S STICKERS DRAWN, each once (sec 1547): a picker with
 * many packs fetched and rendered every pack's art at each refresh, and
 * opened slowly (fuzzypickles' 0955Z item 4). */
bool fzn_sticker_picker_view::drawing() const { return m_draw->isActive(); }

/* THE PICTURE DRAWN BEFORE, put on its row made anew. */
void fzn_sticker_picker_view::show_drawing(QListWidgetItem *item) const
{
	const auto pack = m_drawings->at.constFind(item->data(ROLE_PACK).toByteArray());

	if (pack == m_drawings->at.constEnd() || !pack->contains(item->data(ROLE_ID).toULongLong()))
		return;
	const drawings::one was = pack->value(item->data(ROLE_ID).toULongLong());

	item->setIcon(was.icon);
	item->setData(ROLE_DRAWN, true);
	if (!was.moving.isEmpty()) {
		item->setData(ROLE_MOVING, was.moving);
		item->setData(ROLE_MOVING_FORMAT, (int)was.format);
	}
}

int fzn_sticker_picker_view::draw_shown()
{
	auto *list = qobject_cast<QListWidget *>(m_tabs->currentWidget());
	QElapsedTimer spent;
	int drawn_now = 0;

	m_draw->stop();
	spent.start();

	for (int i = 0; list && i < list->count(); i++) {
		QListWidgetItem *item = list->item(i);
		const QByteArray pack = item->data(ROLE_PACK).toByteArray();
		uint8_t *art = nullptr;
		size_t art_len = 0;
		uint8_t format = 0;

		if (pack.size() != 64 || item->data(ROLE_ART_TRIED).toBool() || !item->icon().isNull())
			continue;
		/* DRAWN IN ANOTHER TAB, as Recent's are. */
		show_drawing(item);
		if (!item->icon().isNull())
			continue;
		/* THE REST LATER, sec 2199: a question to the node for each sticker of
		 * the pack held the window for them all, at every refresh. As long a
		 * pause as this took, so the person has half of the time at worst. */
		if (spent.elapsed() >= DRAW_MS) {
			m_draw->start((int)qMin<qint64>(spent.elapsed(), 500));
			break;
		}
		item->setData(ROLE_ART_TRIED, true);
		/* DRAWN BY THE RENDERER, Lottie included where thorvg is built in
		 * (sec 1151), named otherwise. */
		if (fzn_rpc_sticker_art(&m_rpc->c, pack.constData(), 64, (uint64_t)item->data(ROLE_ID).toULongLong(),
		                        FZN_STICKER_THUMB, ART_MAX, &art, &art_len, &format)
		    == FZN_RPC_OK) {
			const fzn_sticker_render_result r = fzn_sticker_render_art(art, art_len, format, QSize(64, 64));
			if (!r.pixmap.isNull()) {
				const bool moves = fzn_sticker_render_frames(art, art_len, format) > 1;

				m_drawings->at[pack].insert(item->data(ROLE_ID).toULongLong(),
				                            { QIcon(r.pixmap), moves ? QByteArray((const char *)art, (int)art_len) : QByteArray(), format });
				show_drawing(item);
				drawn_now++;
			}
		}
		free(art);
	}
	return drawn_now;
}

bool fzn_sticker_picker_view::refresh()
{
	fzn_rpc_sticker_packs_t packs;
	auto *items = new fzn_rpc_node_sticker_items_resp_t;
	size_t p, i;

	if (fzn_rpc_sticker_list(&m_rpc->c, &packs) != FZN_RPC_OK) {
		say(failed_words(m_rpc));
		fzn_rpc_sticker_packs_release(&packs);
		delete items;
		return m_rpc->c.answered;
	}
	rest(); /* the items are about to go */
	/* DRAWN ONCE, AT THE END: each tab made is the one shown for a moment. */
	const QSignalBlocker quiet(m_tabs);

	/* THE PACK CHOSEN KEPT ACROSS A REFRESH (sec 1567), by its root: the
	 * tabs are made again, and a poll would put the person back on Recent. */
	const QByteArray was = m_tabs->currentWidget() ? m_tabs->currentWidget()->property("pack").toByteArray()
	                                               : QByteArray();
	while (m_tabs->count()) {
		QWidget *w = m_tabs->widget(0);
		m_tabs->removeTab(0);
		delete w;
	}
	/* A PACK LET GO takes its pictures with it. */
	QHash<QByteArray, QHash<quint64, drawings::one>> kept;

	kept.swap(m_drawings->at);
	for (p = 0; p < packs.count; p++) {
		char hex[65];
		fzn_hex_encode(packs.entries[p].root, 32, hex);
		const QByteArray pack(hex, 64);

		if (kept.contains(pack))
			m_drawings->at.insert(pack, kept.take(pack));
		auto *list = new QListWidget;
		list->setViewMode(QListView::IconMode);
		list->setIconSize(QSize(64, 64));
		list->setResizeMode(QListView::Adjust);
		list->setWordWrap(true);
		list->setAccessibleName(tr("Stickers in %1").arg(fzn_own_way(said(packs.entries[p].name,
		                                                   packs.entries[p].name_len))));
		if (fzn_rpc_sticker_items(&m_rpc->c, pack.constData(), 64, items) == FZN_RPC_OK) {
			for (i = 0; i < items->count; i++) {
				const fzn_rpc_node_sticker_item_t *s = &items->entries[i];
				auto *item = new QListWidgetItem(said(s->description, s->description_len), list);
				/* ITS ART DRAWN WHEN ITS TAB IS SHOWN (sec 1547). */
				item->setData(ROLE_PACK, pack);
				item->setData(ROLE_ID, (qulonglong)s->id);
				item->setData(ROLE_DRAWN, false);
				item->setData(ROLE_LIMIT, (int)s->text_limit);
				item->setData(ROLE_DESCRIPTION, said(s->description, s->description_len));
				item->setData(ROLE_FLAGS, (int)s->flags);
				show_drawing(item);
			}
		}
		connect(list, &QListWidget::itemActivated, [this](QListWidgetItem *item) {
			QListWidget *l = item ? item->listWidget() : nullptr;
			if (l)
				pick_item(item);
		});
		qtkit_choose_by_screen_reader(list, [this, list](const QModelIndex &at) { pick_item(list->item(at.row())); });
		/* A CLICK is a person touching it: its sound, where it has one;
		 * choosing it to send stays activation. */
		connect(list, &QListWidget::itemClicked, [this](QListWidgetItem *item) { clicked(item); });
		list->setProperty("pack", pack);
		/* AS WRITTEN: a tab takes "&" for its key (sec 2045). */
		m_tabs->addTab(list, qtkit_plain_caption(said(packs.entries[p].name, packs.entries[p].name_len)));
	}
	/* SAID HOW, sec 1548: an empty picker names the way to fill it. */
	say(packs.count ? QString()
	                              : tr("No sticker packs kept yet. Add some with \"Add sticker packs\", or keep "
	                                   "the pack of a sticker someone sent you."));
	fzn_rpc_sticker_packs_release(&packs);
	delete items;
	show_recent();
	fzn_tab_as_read(this);
	if (!was.isEmpty())
		(void)show_pack(QString::fromLatin1(was));
	(void)draw_shown();
	return true;
}

/* THE RECENT TAB, sec 1317: the stickers this user sent lately, from any
 * of their hosts, newest first -- each as its pack's tab shows it, so it
 * asks the node for no art; one whose pack is not kept here is left out.
 * First among the tabs, and not shown when it would be empty or the node
 * cannot say. */
void fzn_sticker_picker_view::show_recent()
{
	auto *sent = new fzn_rpc_sticker_match_resp_t;
	auto *list = new QListWidget;

	memset(sent, 0, sizeof *sent);
	if (fzn_rpc_sticker_recent(&m_rpc->c, sent) == FZN_RPC_OK)
		for (size_t i = 0; i < sent->count; i++) {
			char hex[65];

			fzn_hex_encode(sent->entries[i].root, 32, hex);
			const QByteArray pack(hex, 64);
			for (int t = 0; t < m_tabs->count(); t++) {
				auto *l = qobject_cast<QListWidget *>(m_tabs->widget(t));
				if (!l || l->property("pack").toByteArray() != pack)
					continue;
				for (int r = 0; r < l->count(); r++)
					if (l->item(r)->data(ROLE_ID).toULongLong() == (qulonglong)sent->entries[i].id)
						list->addItem(l->item(r)->clone());
			}
		}
	delete sent;
	if (!list->count()) {
		delete list;
		return;
	}
	list->setViewMode(QListView::IconMode);
	list->setIconSize(QSize(64, 64));
	list->setResizeMode(QListView::Adjust);
	list->setWordWrap(true);
	list->setAccessibleName(tr("Stickers you sent lately"));
	list->setProperty("recent", true);
	connect(list, &QListWidget::itemActivated, [this](QListWidgetItem *item) { pick_item(item); });
	qtkit_choose_by_screen_reader(list, [this, list](const QModelIndex &at) { pick_item(list->item(at.row())); });
	connect(list, &QListWidget::itemClicked, [this](QListWidgetItem *item) { clicked(item); });
	m_tabs->insertTab(0, list, tr("Recent"));
	m_tabs->setCurrentIndex(0);
}

/* PACK `pack`'S LIST, counting packs alone (the Recent tab is none). */
QListWidget *fzn_sticker_picker_view::pack_list(int pack) const
{
	for (int t = 0; t < m_tabs->count(); t++) {
		auto *l = qobject_cast<QListWidget *>(m_tabs->widget(t));
		if (!l || l->property("recent").toBool())
			continue;
		if (pack-- == 0)
			return l;
	}
	return nullptr;
}

int fzn_sticker_picker_view::pack_of_root(const QByteArray &root) const
{
	for (int pack = 0; !root.isEmpty() && pack_list(pack); pack++)
		if (pack_list(pack)->property("pack").toByteArray() == root)
			return pack;
	return -1;
}

int fzn_sticker_picker_view::pack_of_tab(int tab) const
{
	QWidget *w = m_tabs->widget(tab);
	int pack = 0;

	if (!w || w->property("recent").toBool())
		return -1;
	for (int t = 0; t < tab; t++)
		if (!m_tabs->widget(t)->property("recent").toBool())
			pack++;
	return pack;
}

QStringList fzn_sticker_picker_view::recent() const
{
	QStringList out;
	auto *l = m_tabs->count() ? qobject_cast<QListWidget *>(m_tabs->widget(0)) : nullptr;

	for (int r = 0; l && l->property("recent").toBool() && r < l->count(); r++)
		out << l->item(r)->text();
	return out;
}

bool fzn_sticker_picker_view::pick_recent(int row)
{
	auto *l = m_tabs->count() ? qobject_cast<QListWidget *>(m_tabs->widget(0)) : nullptr;

	return l && l->property("recent").toBool() && pick_item(l->item(row));
}

bool fzn_sticker_picker_view::pick(int pack, int row)
{
	QListWidget *list = pack_list(pack);

	return pick_item(list ? list->item(row) : nullptr);
}

bool fzn_sticker_picker_view::touch(int pack, int row)
{
	QListWidget *list = pack_list(pack);
	QListWidgetItem *item = list ? list->item(row) : nullptr;

	play(item);
	return sound(item);
}

/* A TOUCHED STICKER THAT MOVES PLAYS, sec 1322: one at a time, for three
 * loops, then back on its still; one that does not, nothing. */
void fzn_sticker_picker_view::play(QListWidgetItem *item)
{
	if (m_playing && m_playing != item)
		rest();
	if (!item || item->data(ROLE_MOVING).toByteArray().isEmpty() || m_playing == item)
		return;
	m_playing = item;
	m_sounds->still = item->icon();
	m_sounds->playing_for.start();
	m_play->start();
}

void fzn_sticker_picker_view::play_frame()
{
	const qint64 ms = m_sounds->playing_for.elapsed();

	if (!m_playing || ms >= PLAY_LOOP_MS * PLAY_LOOPS) {
		rest();
		return;
	}
	const QByteArray art = m_playing->data(ROLE_MOVING).toByteArray();
	const fzn_sticker_render_result r =
	        fzn_sticker_render_art((const uint8_t *)art.constData(), (size_t)art.size(),
	                               (uint8_t)m_playing->data(ROLE_MOVING_FORMAT).toInt(), QSize(64, 64),
	                               (float)(ms % PLAY_LOOP_MS) / (float)PLAY_LOOP_MS);
	if (!r.pixmap.isNull())
		m_playing->setIcon(QIcon(r.pixmap));
}

void fzn_sticker_picker_view::rest()
{
	m_play->stop();
	if (m_playing && !m_sounds->still.isNull())
		m_playing->setIcon(m_sounds->still);
	m_playing = nullptr;
}

bool fzn_sticker_picker_view::playing() const { return m_playing != nullptr; }

/* A STICKER'S SOUND, sec 1314: written once from the node, as the log
 * writes it (sec 1301), then handed to the host's player on each touch. */
bool fzn_sticker_picker_view::sound(QListWidgetItem *item)
{
	if (!item || !m_sound || !(item->data(ROLE_FLAGS).toInt() & FZN_STICKER_FLAG_SOUND))
		return false;
	const QByteArray pack = item->data(ROLE_PACK).toByteArray();
	const uint64_t id = (uint64_t)item->data(ROLE_ID).toULongLong();
	const QString key = QString::fromLatin1(pack) + QLatin1Char('/') + QString::number((qulonglong)id);
	auto at = m_sounds->at.constFind(key);
	if (at != m_sounds->at.constEnd()) {
		m_sound(at.value());
		return true;
	}
	if (!m_sounds->dir.isValid())
		return false;
	const QString path =
	        m_sounds->dir.filePath(QStringLiteral("%1-%2").arg(QString::fromLatin1(pack.left(16))).arg((qulonglong)id));
	const QByteArray p = path.toUtf8();
	uint64_t bytes = 0;
	if (fzn_rpc_sticker_sound(&m_rpc->c, pack.constData(), (size_t)pack.size(), id, p.constData(), (size_t)p.size(),
	                          &bytes)
	    != FZN_RPC_OK) {
		say(failed_words(m_rpc));
		return false;
	}
	m_sounds->at.insert(key, path);
	m_sound(path);
	return true;
}

bool fzn_sticker_picker_view::pick_found(int row)
{
	return pick_item(m_found->item(row));
}

void fzn_sticker_picker_view::set_find(const QString &text)
{
	const QByteArray typed = text.trimmed().toUtf8();
	auto *matched = new fzn_rpc_sticker_match_resp_t;
	size_t i;

	if (m_playing && m_playing->listWidget() == m_found)
		rest();
	m_found->clear();
	if (typed.isEmpty()) {
		m_found->hide();
		m_tabs->show();
		delete matched;
		return;
	}
	m_tabs->hide();
	m_found->show();
	memset(matched, 0, sizeof *matched);
	if (fzn_rpc_sticker_match(&m_rpc->c, typed.constData(), (size_t)typed.size(), matched) != FZN_RPC_OK) {
		say(failed_words(m_rpc));
		delete matched;
		return;
	}
	/* EACH FOUND AS ITS PACK'S TAB SHOWS IT -- drawn, its box -- so a
	 * search asks the node for no art; one in a pack not listed here yet is
	 * left until a refresh lists it. */
	for (i = 0; i < matched->count; i++) {
		char hex[65];

		fzn_hex_encode(matched->entries[i].root, 32, hex);
		const QByteArray pack(hex, 64);
		for (int t = 0; t < m_tabs->count(); t++) {
			auto *list = qobject_cast<QListWidget *>(m_tabs->widget(t));
			if (!list || list->property("pack").toByteArray() != pack)
				continue;
			for (int r = 0; r < list->count(); r++)
				if (list->item(r)->data(ROLE_ID).toULongLong() == (qulonglong)matched->entries[i].id)
					m_found->addItem(list->item(r)->clone());
		}
	}
	say(m_found->count() ? QString() : tr("No sticker kept here fits that."));
	delete matched;
}

QStringList fzn_sticker_picker_view::found() const
{
	QStringList out;

	for (int r = 0; r < m_found->count(); r++)
		out << m_found->item(r)->text();
	return out;
}

bool fzn_sticker_picker_view::ask_words(int limit, QString *words)
{
	if (!m_words_row) {
		m_words_row = new QWidget(this);
		m_words_said = fzn_plain_label(m_words_row);
		m_words_said->setWordWrap(true);
		m_words_edit = new QLineEdit(m_words_row);
		qtkit_enter_key(m_words_edit, Qt::EnterKeySend);
		m_words_edit->setAccessibleName(tr("What the sticker says"));
		m_words_send = new QPushButton(tr("Send"), m_words_row);
		m_words_cancel = new QPushButton(tr("Cancel"), m_words_row);
		auto *col = new QVBoxLayout(m_words_row);
		fzn_no_margins(col);
		auto *row = new QHBoxLayout;
		row->addWidget(m_words_edit, 1);
		row->addWidget(m_words_send);
		row->addWidget(m_words_cancel);
		col->addWidget(m_words_said);
		col->addLayout(row);
		if (auto *box = qobject_cast<QBoxLayout *>(layout()))
			box->addWidget(m_words_row);
	}
	m_words_said->setText(tr("What it says, up to %1").arg(fzn_count_words(limit, "character", "characters")));
	m_words_edit->setMaxLength(limit);
	m_words_edit->clear();
	m_words_row->show();
	fzn_type_here(m_words_edit);
	QEventLoop wait;
	int answer = 0;
	/* ANOTHER STICKER CHOSEN MEANWHILE has the row, and this one is not sent: both waited on
	 * the one button, and went with the words of the second. */
	const unsigned mine = ++m_words_asks;
	const QMetaObject::Connection sent = connect(m_words_send, &QPushButton::clicked, [&]() {
		answer = mine == m_words_asks;
		wait.quit();
	});
	const QMetaObject::Connection entered = connect(m_words_edit, &QLineEdit::returnPressed, [&]() {
		answer = mine == m_words_asks;
		wait.quit();
	});
	const QMetaObject::Connection cancelled = connect(m_words_cancel, &QPushButton::clicked, [&]() {
		answer = 0;
		wait.quit();
	});
	/* GONE WHILE IT WAITS: the buttons that would end it are too. */
	QPointer<fzn_sticker_picker_view> here(this);
	connect(this, &QObject::destroyed, &wait, &QEventLoop::quit);
	wait.exec();
	if (!here)
		return false;
	disconnect(sent);
	disconnect(entered);
	disconnect(cancelled);
	m_words_row->hide();
	if (answer)
		*words = m_words_edit->text();
	return answer != 0;
}

bool fzn_sticker_picker_view::pick_item(QListWidgetItem *item)
{
	char ref[FZN_STICKER_REF_SENT_MAX + 1];
	size_t ref_len = 0;

	if (!item || !m_pick)
		return false;
	QByteArray p = item->data(ROLE_PACK).toByteArray();
	const uint64_t id = (uint64_t)item->data(ROLE_ID).toULongLong();
	const int limit = item->data(ROLE_LIMIT).toInt();
	QString words;

	/* A MESSAGE OR NAME STICKER ASKS FOR ITS WORDS, sec 1296: the box holds
	 * what the sender writes, so a choice with none to ask is half a
	 * sticker. Cancelled, nothing is sent; left empty, it goes as drawn. */
	if (limit > 0 && m_pick_words) {
		m_pick_words(p, (quint64)id, limit, item->data(ROLE_DESCRIPTION).toString());
		return true;
	}
	if (limit > 0) {
		bool ok = false;
		QPointer<fzn_sticker_picker_view> here(this);

		if (m_words)
			ok = m_words(item->data(ROLE_DESCRIPTION).toString(), limit, &words);
		else
			ok = ask_words(limit, &words);
		if (!ok || !here)
			return false;
		words = words.trimmed().left(limit);
	}
	const QByteArray w = words.toUtf8();
	if ((w.isEmpty() ? fzn_rpc_sticker_reference(&m_rpc->c, p.constData(), (size_t)p.size(), id, ref, sizeof ref,
	                                             &ref_len)
	                 : fzn_rpc_sticker_reference_words(&m_rpc->c, p.constData(), (size_t)p.size(), id,
	                                                   w.constData(), (size_t)w.size(), ref, sizeof ref,
	                                                   &ref_len))
	    != FZN_RPC_OK) {
		say(failed_words(m_rpc));
		return false;
	}
	m_pick(QString::fromUtf8(ref, (int)ref_len));
	/* PICKED, TOLD (sec 1548): a host showing the picker in a sheet of its
	 * own closes it here. */
	if (m_picked)
		m_picked();
	return true;
}

/* WHAT AN ACT CAME TO, said and told the host's log (sec 1567), as the
 * contacts, hosts and settings views tell theirs (secs 1553, 1565). */
void fzn_sticker_picker_view::say(const QString &words)
{
	m_status->setText(words);
	if (m_log && !words.isEmpty())
		m_log(words);
}

void fzn_sticker_picker_view::on_log(std::function<void(const QString &line)> log) { m_log = std::move(log); }

bool fzn_sticker_picker_view::sound_set() const { return (bool)m_sound; }

bool fzn_sticker_picker_view::log_set() const { return (bool)m_log; }

bool fzn_sticker_picker_view::show_pack(const QString &root_hex)
{
	const QByteArray want = root_hex.trimmed().toLatin1().toLower();

	for (int t = 0; want.size() == 64 && t < m_tabs->count(); t++)
		if (m_tabs->widget(t)->property("pack").toByteArray().toLower() == want) {
			m_tabs->setCurrentIndex(t);
			return true;
		}
	return false;
}

bool fzn_sticker_picker_view::save_pack(int pack, const QString &path)
{
	QWidget *tab = pack_list(pack);
	const QByteArray hex = tab ? tab->property("pack").toByteArray() : QByteArray();
	const QString name = tab ? m_tabs->tabText(m_tabs->indexOf(tab)) : QString();
	uint8_t root[32];

	if (hex.size() != 64 || fzn_hex_decode(hex.constData(), root, sizeof root) != 0 || path.isEmpty())
		return false;
	QTemporaryFile staged(fzn_staged_template("pack"));
	const QByteArray at = fzn_stage_out(path, staged).toUtf8();
	if (at.isEmpty()) {
		say(tr("%1 could not be saved: no place to write it.").arg(fzn_own_way(name)));
		return false;
	}
	if (fzn_rpc_sticker_file_write(&m_rpc->c, root, at.constData(), (size_t)at.size(), nullptr) != FZN_RPC_OK) {
		say(tr("%1 could not be saved: %2").arg(fzn_own_way(name), failed_words(m_rpc)));
		return false;
	}
	if (!fzn_stage_out_done(path, staged)) {
		say(tr("%1 could not be written to %2.").arg(fzn_own_way(name), fzn_own_way(qtkit_picked_name(path))));
		return false;
	}
	say(tr("Saved %1 to %2; any host keeps it again with Add sticker packs.")
	                          .arg(fzn_own_way(name), fzn_own_way(qtkit_picked_name(path))));
	return true;
}

bool fzn_sticker_picker_view::forget(int pack)
{
	QWidget *tab = pack_list(pack);
	const QByteArray hex = tab ? tab->property("pack").toByteArray() : QByteArray();
	const QString name = tab ? m_tabs->tabText(m_tabs->indexOf(tab)) : QString();
	uint8_t root[32];

	if (hex.size() != 64 || fzn_hex_decode(hex.constData(), root, sizeof root) != 0)
		return false;
	if (fzn_rpc_sticker_forget(&m_rpc->c, root) != FZN_RPC_OK) {
		say(failed_words(m_rpc));
		return false;
	}
	refresh();
	say(tr("Let %1 go.").arg(fzn_own_way(name)));
	return true;
}

bool fzn_sticker_picker_view::keep_files(const QStringList &paths)
{
	QStringList files = paths.isEmpty()
	                            ? QFileDialog::getOpenFileNames(this, tr("Add sticker packs"), QString(),
	                                                            qtkit_name_filter(tr("Sticker packs and their specs (*.fzs *.spec)")))
	                            : paths;
	QStringList why;
	int kept = 0;

	if (files.isEmpty())
		return false;
	for (const QString &f : files) {
		/* A PHONE'S PICKED PACK, staged for the node (sec 1532). */
		QTemporaryFile staged(fzn_staged_template("pack"));
		const QByteArray at = fzn_stage_in(f, staged).toUtf8();
		uint8_t root[32];
		int host_only = 0;
		if (at.isEmpty())
			why << tr("%1: it could not be read").arg(fzn_own_way(qtkit_picked_name(f)));
		else if (fzn_rpc_sticker_file_keep(&m_rpc->c, at.constData(), (size_t)at.size(), root, &host_only)
		         == FZN_RPC_OK)
			kept++;
		else
			why << QStringLiteral("%1: %2").arg(qtkit_picked_name(f), failed_words(m_rpc));
	}
	refresh();
	/* EACH FILE REFUSED, A LINE TO THE HOST'S LOG (sec 1567), before the
	 * summary that names them all. */
	for (const QString &w : why)
		if (m_log)
			m_log(w);
	QString words = tr("Kept %1 of %2.").arg(kept).arg(files.size());
	if (!why.isEmpty())
		words += QLatin1Char(' ') + why.join(QStringLiteral("; ")) + QLatin1Char('.');
	say(words);
	return kept == files.size();
}

QStringList fzn_sticker_picker_view::shown() const
{
	QStringList out;
	for (int t = 0; t < m_tabs->count(); t++) {
		auto *list = qobject_cast<QListWidget *>(m_tabs->widget(t));
		if (list && list->property("recent").toBool())
			continue;
		out << m_tabs->tabText(t);
		for (int i = 0; list && i < list->count(); i++)
			out << QStringLiteral("  %1%2").arg(list->item(i)->text(),
			                                    list->item(i)->data(ROLE_DRAWN).toBool()
			                                            ? QStringLiteral(" [drawn]")
			                                            : QString());
	}
	return out;
}

QString fzn_sticker_picker_view::status() const { return m_status->text(); }
