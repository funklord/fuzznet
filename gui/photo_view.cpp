/* The photographs this user's hosts hold, as a widget: gui/photo_view.h,
 * secs 1450, 1460. */
#include "photo_view.h"
#include "own_way.h"
#include "let_press.h"
#include "tab_as_read.h"
#include "type_here.h"
#include "compact.h"
#include "count_words.h"
#include "answer_near.h"
#include "phone_layout.h"
#include "picture_load.h"
#include "plain_label.h"
#include "clock_words.h"
#include <qtkit/qtkit_sheet.h>
#include <qtkit/qtkit_flow_layout.h>
#include "keep_place.h"
#include "fetch_watch.h"
#include "long_work.h"
#include "size_words.h"

#include "rpc_ask.h"

/* A FINDER'S KEYS INTO ITS LIST, sec 1975. */
#include <qtkit/qtkit_list.h>

extern "C" {
#include "../media/tags.h"
}

extern "C" {
#include "../local/rpc_encoding.h"
}

#include <QBuffer>
#include <QDate>
#include <QDateTimeEdit>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QIcon>
#include <QImageReader>
#include <QLabel>
#include <QLineEdit>
#include <QLocale>
#include <QMap>
#include <QSet>
#include <QPixmap>
#include <QPushButton>
#include <QResizeEvent>
#include <QScrollBar>
#include <QTimer>
#include <QTransform>
#include <QTreeWidget>
#include <QVBoxLayout>

#include <algorithm>
#include <memory>

#include <stdlib.h>
#include <string.h>

#define ROLE_ROOT (Qt::UserRole)
#define ROLE_HERE (Qt::UserRole + 1)
#define ROLE_FIND (Qt::UserRole + 2)
#define ROLE_TURN (Qt::UserRole + 3)
#define ROLE_VIDEO (Qt::UserRole + 4)
#define ROLE_TAKEN (Qt::UserRole + 5) /* "YYYY-MM-DDTHH:MM:SS", or empty */
/* A MONTH ROW'S NAME, which its words carry with a count after it. */
#define ROLE_MONTH (Qt::UserRole + 6)

/* A THUMBNAIL is read from this much of a photograph's start: EXIF's APP1,
 * which holds it, is at most 64 KiB. */
#define THUMB_HEAD (64u * 1024u)
#define THUMB_SIDE 48
/* AND WHERE THE CAMERA WROTE NONE (sec 1461) -- a screenshot, a PNG, a
 * photograph an editor saved -- the picture itself, held here and no
 * larger than this, decoded straight to a thumbnail's size: a JPEG's
 * decoder scales as it decodes, so it costs a fraction of the whole. */
#define THUMB_DECODE_MAX (16u * 1024u * 1024u)

/* THE MOST A PHOTOGRAPH SHOWN MAY BE: its bytes read whole, a camera's
 * largest JPEG well within it. */
#define PHOTO_BYTES_MAX (64u * 1024u * 1024u)
/* A CAMERA'S OWN SMALL PICTURE: 160 pixels as a rule, some twice that. */
#define THUMB_CAMERA_MAX 640
/* The preview's side. */
#define PREVIEW_SIDE 300

static QString failed_words(const fzn_gui_rpc *r)
{
	return QString::fromUtf8(fzn_gui_rpc_silent(r));
}

static QString words(const char *text)
{
	char shown[4u * 256u + 1u];
	fzn_rpc_tty_escape(text, strlen(text), shown, sizeof shown);
	return QString::fromUtf8(shown);
}

/* A PLACE as people read one: "33.8650 degrees S, 20.2250 degrees E", the
 * hemisphere a letter in place of a sign. */
static QString place_words(int32_t lat_e7, int32_t lon_e7)
{
	const double lat = lat_e7 / 1e7, lon = lon_e7 / 1e7;
	return QStringLiteral("%1° %2, %3° %4")
	        .arg(qAbs(lat), 0, 'f', 4)
	        .arg(lat < 0 ? QLatin1Char('S') : QLatin1Char('N'))
	        .arg(qAbs(lon), 0, 'f', 4)
	        .arg(lon < 0 ? QLatin1Char('W') : QLatin1Char('E'));
}

fzn_photo_view::fzn_photo_view(fzn_notebook_view_ask_t ask, void *ask_ctx, QWidget *parent)
    : QWidget(parent), m_rpc(new fzn_gui_rpc), m_since(new fzn_rpc_since()), m_drawing(new fzn_picture_job), m_thumbing(new fzn_picture_job)
{
	/* TOLD WHEN A HOST PINS THE LAYOUT, as every view is (sec 1580). */
	fzn_phone_layout_watch(this);
	fzn_gui_rpc_init(m_rpc, ask, ask_ctx);

	m_find = new QLineEdit(this);
	m_find->setPlaceholderText(tr("Find a photograph"));
	m_find->setAccessibleName(tr("Find a photograph by its camera, its time or its name"));
	m_find->setClearButtonEnabled(true);
	qtkit_name_clear_button(m_find);
	m_tree = new QTreeWidget(this);
	fzn_rows_own_way(m_tree);
	m_tree->setColumnCount(5);
	m_tree->setHeaderLabels({ tr("Taken"), tr("Camera"), tr("Size"), tr("Place"), tr("Where") });
	m_tree->header()->setStretchLastSection(true);
	/* A COLUMN AS WIDE AS A HUNDRED ROWS NEED, sec 2206: Qt measures a thousand of
	 * each at every change, a second of the window. */
	m_tree->header()->setResizeContentsPrecision(100);
	m_tree->setSelectionMode(QAbstractItemView::SingleSelection);
	m_tree->setAccessibleName(tr("The photographs, by month taken"));
	lay_narrow(false); /* a window opened wide is never resized out of narrow: its dates were cut */
	m_picture = fzn_plain_label(this);
	m_picture->setAlignment(Qt::AlignCenter);
	m_picture->setMinimumHeight(120);
	m_picture->setAccessibleName(tr("The photograph chosen"));
	m_fetch = new QPushButton(tr("Get it"), this);
	m_play_button = new QPushButton(tr("Play"), this);
	m_play_button->setToolTip(tr("Play the video chosen"));
	m_refresh = new QPushButton(tr("Refresh"), this);
	m_adjust = new QPushButton(tr("Adjust date"), this);
	m_adjust->setToolTip(tr("Correct when the photograph chosen was taken"));
	m_status = fzn_plain_label(this);
	m_status->setWordWrap(true);

	/* THE ACTS ON THE ONE CHOSEN, then Refresh: a phone's 320 px holds
	 * three buttons a row (sec 1718). */
	auto *row = new qtkit_flow_layout(nullptr, 0, -1, -1);
	row->addWidget(m_play_button);
	row->addWidget(m_fetch);
	row->addWidget(m_adjust);
	auto *again = new QHBoxLayout;
	again->addWidget(m_refresh);
	again->addStretch(1);
	/* WHEN IT WAS TAKEN, adjusted under the list (sec 1718). */
	m_date_bar = new QWidget(this);
	{
		auto *box = new QVBoxLayout(m_date_bar);
		fzn_no_margins(box);
		auto *acts = new qtkit_flow_layout(nullptr, 0, -1, -1);
		auto *what = fzn_plain_label(tr("When it was taken, as every device lists it; the file is left as it is."),
		                             m_date_bar);
		auto *save = new QPushButton(tr("Save"), m_date_bar);
		auto *own = new QPushButton(tr("Use the file's own"), m_date_bar);
		auto *cancel = new QPushButton(tr("Cancel"), m_date_bar);

		what->setWordWrap(true);
		m_date = new QDateTimeEdit(m_date_bar);
		m_date->setDisplayFormat(QStringLiteral("yyyy-MM-dd HH:mm:ss"));
		m_date->setCalendarPopup(true);
		m_date->setAccessibleName(tr("When the photograph was taken"));
		cancel->setAccessibleName(tr("Cancel adjusting the date"));
		box->addWidget(what);
		box->addWidget(m_date);
		acts->addWidget(save);
		acts->addWidget(own);
		acts->addWidget(cancel);
		box->addLayout(acts);
		connect(save, &QPushButton::clicked, [this]() { (void)save_date(); });
		connect(own, &QPushButton::clicked, [this]() { (void)use_files_date(); });
		connect(cancel, &QPushButton::clicked, [this]() { m_date_bar->hide(); });
	}
	m_date_bar->hide();
	auto *col = new QVBoxLayout(this);
	col->addWidget(m_find);
	col->addWidget(m_tree, 2);
	col->addWidget(m_picture, 1);
	col->addWidget(m_date_bar);
	col->addLayout(row);
	col->addLayout(again);
	col->addWidget(m_status);

	connect(m_tree, &QTreeWidget::currentItemChanged, [this](QTreeWidgetItem *, QTreeWidgetItem *) {
		show_chosen();
		date_follows_choice();
	});
	qtkit_choose_by_screen_reader(m_tree, nullptr);
	connect(m_fetch, &QPushButton::clicked, [this]() { fetch(); });
	connect(m_play_button, &QPushButton::clicked, [this]() { play(); });
	connect(m_tree, &QTreeWidget::itemActivated, [this](QTreeWidgetItem *, int) { play(); });
	/* RETURN SHOWS THE FIRST FOUND, and plays it where it is a video; a
	 * month is no photograph, so its first found is. */
	qtkit_find_by_keys(m_find, m_tree, [this](const QModelIndex &at) {
		QTreeWidgetItem *it = m_tree->itemFromIndex(at);
		int i;

		if (it && !it->parent())
			for (i = 0; i < it->childCount(); i++)
				if (!it->child(i)->isHidden()) {
					it = it->child(i);
					break;
				}
		if (!it)
			return;
		m_tree->setCurrentItem(it);
		(void)play();
	});
	connect(m_refresh, &QPushButton::clicked, [this]() { refresh(); });
	connect(m_adjust, &QPushButton::clicked, [this]() { (void)open_date(); });
	connect(m_find, &QLineEdit::textChanged, [this](const QString &) { apply_filter(); });
	m_fetch->setEnabled(false);
	m_play_button->setEnabled(false);
	m_adjust->setEnabled(false);
	m_tree->setIconSize(QSize(THUMB_SIDE, THUMB_SIDE));
	m_thumb_timer = new QTimer(this);
	m_thumb_timer->setInterval(5);
	connect(m_thumb_timer, &QTimer::timeout, [this]() {
		if (!thumbnail_step())
			m_thumb_timer->stop();
	});
	/* THOSE SCROLLED TO are read then. */
	connect(m_tree->verticalScrollBar(), &QScrollBar::valueChanged, [this](int) {
		if (!m_thumbs_wanted.isEmpty())
			m_thumb_timer->start();
	});
	m_work = new fzn_long_work(this);
	/* WHAT CAME OF ONE ASKED FOR, sec 2205: how far takes the place of its own words
	 * alone, and one that came is shown. */
	m_fetching = new fzn_fetch_watch(this, &m_rpc->c, [this](fzn_fetch_watch::kind k, const QString &line) {
		if (k == fzn_fetch_watch::FAR && m_status->text() != m_fetching_said && !m_status->text().isEmpty())
			return;
		if (k == fzn_fetch_watch::ARRIVED)
			(void)refresh();
		m_status->setText(line);
		m_fetching_said = line;
	});
	/* AN ACT's ANSWER UNDER THE ACT, sec 1731. */
	fzn_answer_near(this, m_status);
	fzn_tab_as_read(this);
}

fzn_photo_view::~fzn_photo_view()
{
	delete m_drawing;
	delete m_thumbing;
	qDeleteAll(m_left_out);
	delete m_since;
	delete m_rpc;
}

/* ---- when it was taken, adjusted, sec 1718 ---------------------------------------- */

bool fzn_photo_view::date_open() const { return !m_date_bar->isHidden(); }

QDateTime fzn_photo_view::date_shown() const { return m_date->dateTime(); }

void fzn_photo_view::set_date(const QDateTime &when) { m_date->setDateTime(when); }

/* OPENED FOR THE ONE CHOSEN at the time listed -- the person's word where
 * one stands -- or, at none, today's noon to begin from. */
bool fzn_photo_view::open_date()
{
	QTreeWidgetItem *it = chosen();

	if (!it || !it->parent())
		return false;
	m_dating = it->data(0, ROLE_ROOT).toByteArray();
	m_dating_said = it->text(0);
	const QDateTime at = QDateTime::fromString(it->data(0, ROLE_TAKEN).toString(), QStringLiteral("yyyy-MM-ddTHH:mm:ss"));
	m_date->setDateTime(at.isValid() ? at : QDateTime(QDate::currentDate(), QTime(12, 0)));
	m_date_bar->show();
	fzn_type_here(m_date);
	return true;
}

/* THE DATE IS THE PHOTOGRAPH's IT WAS OPENED ON, sec 2025: open for A
 * with B chosen, Save wrote A's date while B was shown. Another chosen,
 * or A gone in a refresh, closes it, said. */
void fzn_photo_view::date_follows_choice()
{
	QTreeWidgetItem *it = chosen();

	if (m_photo_filling || !date_open())
		return;
	if (it && it->parent() && it->data(0, ROLE_ROOT).toByteArray() == m_dating)
		return;
	m_date_bar->hide();
	m_status->setText(tr("The date being adjusted for %1 was not saved: another was chosen, or it is no longer "
	                     "listed.")
	                          .arg(m_dating_said));
}

bool fzn_photo_view::save_date()
{
	if (m_dating.size() != 32 || !date_open())
		return false;
	const QByteArray v = m_date->dateTime().toString(QStringLiteral("yyyy-MM-ddTHH:mm:ss")).toLatin1();
	if (fzn_rpc_library_tag(&m_rpc->c, (const uint8_t *)m_dating.constData(), "taken", v.constData(),
	                        (size_t)v.size())
	    != FZN_RPC_OK) {
		m_status->setText(failed_words(m_rpc));
		return false;
	}
	m_date_bar->hide();
	refresh();
	m_status->setText(tr("Taken %1, as every device lists it now.")
	                          .arg(m_date->dateTime().toString(QStringLiteral("yyyy-MM-dd HH:mm"))));
	return true;
}

bool fzn_photo_view::use_files_date()
{
	if (m_dating.size() != 32 || !date_open())
		return false;
	if (fzn_rpc_library_tag(&m_rpc->c, (const uint8_t *)m_dating.constData(), "taken", nullptr, 0) != FZN_RPC_OK) {
		m_status->setText(failed_words(m_rpc));
		return false;
	}
	m_date_bar->hide();
	refresh();
	m_status->setText(tr("The photograph is listed by the time its file says again."));
	return true;
}

void fzn_photo_view::on_play(std::function<void(const QByteArray &, const QString &)> play)
{
	m_play = std::move(play);
}

/* A VIDEO'S LENGTH as a clock reads it. */
static QString length_words(uint64_t ms)
{
	return fzn_clock_words(ms / 1000u);
}

void fzn_photo_view::answer_binary(int (*answer)(void *ctx, const uint8_t *msg, size_t len, uint8_t *reply,
                                                 size_t reply_cap, size_t *reply_len),
                                   void *ctx)
{
	m_rpc->c.binary_answer = answer;
	m_rpc->c.binary_ctx = ctx;
}

/* THE MONTH a time taken is of, as the tree says it. */
static QString month_words(const QString &taken)
{
	const QDate d = QDate::fromString(taken.left(7) + QStringLiteral("-01"), QStringLiteral("yyyy-MM-dd"));

	return d.isValid() ? QLocale().toString(d, QStringLiteral("MMMM yyyy")) : fzn_photo_view::tr("When unknown");
}

/* ONE PHOTOGRAPH'S ROW, made or changed. */
static void fill_row(QTreeWidgetItem *p, const fzn_rpc_photo_entry_t *e)
{
	const QString taken = QString::fromLatin1(e->taken);
	const unsigned others = e->holders - (e->held_here && e->holders ? 1u : 0u);

	/* "2023-07-14T21:45:30" said as "2023-07-14 21:45". */
	p->setText(0, taken.isEmpty() ? words(e->name) : taken.left(10) + QLatin1Char(' ') + taken.mid(11, 5));
	p->setText(1, words(e->camera));
	const QString size = e->width && e->height ? QStringLiteral("%1 × %2").arg(e->width).arg(e->height) : QString();
	if (e->video) {
		const QString length = e->duration_ms ? length_words(e->duration_ms) : QString();
		const QString both = size.isEmpty() || length.isEmpty() ? size + length : size + QStringLiteral(", ") + length;
		p->setText(2, both.isEmpty() ? fzn_photo_view::tr("video") : fzn_photo_view::tr("%1 video").arg(both));
	} else {
		p->setText(2, size);
	}
	p->setText(3, e->place ? place_words(e->latitude_e7, e->longitude_e7) : QString());
	p->setText(4, e->held_here ? (others ? fzn_photo_view::tr("here, and on %1").arg(fzn_count_words(others, "other host", "other hosts")) : fzn_photo_view::tr("here"))
	              : others   ? fzn_photo_view::tr("on %1").arg(fzn_count_words(others, "host", "hosts"))
	                         : fzn_photo_view::tr("nowhere seen"));
	p->setData(0, ROLE_ROOT, QByteArray((const char *)e->root, 32));
	p->setData(0, ROLE_HERE, (bool)e->held_here);
	p->setData(0, ROLE_TURN, (int)e->orientation);
	p->setData(0, ROLE_VIDEO, (bool)e->video);
	p->setData(0, ROLE_TAKEN, taken);
	p->setData(0, ROLE_FIND, QStringList({ p->text(0), p->text(1), words(e->name), month_words(taken) }).join(QLatin1Char('\n')));
	p->setData(0, Qt::AccessibleTextRole, (e->video ? fzn_photo_view::tr("A video, %1") : fzn_photo_view::tr("A photograph, %1"))
	                                              .arg(taken.isEmpty() ? words(e->name) : p->text(0)));
}

/* BY MONTH, newest first; the photographs of no time said last. */
static bool sooner(const QTreeWidgetItem *a, const QTreeWidgetItem *b)
{
	const QString x = a->data(0, ROLE_TAKEN).toString(), y = b->data(0, ROLE_TAKEN).toString();

	if (x.isEmpty() != y.isEmpty())
		return !x.isEmpty();
	return x != y ? x > y : a->data(0, ROLE_ROOT).toByteArray() < b->data(0, ROLE_ROOT).toByteArray();
}

static QTreeWidgetItem *new_month(const QTreeWidgetItem *first)
{
	auto *month = new QTreeWidgetItem;

	month->setData(0, ROLE_MONTH, month_words(first->data(0, ROLE_TAKEN).toString()));
	return month;
}

/* ITS COUNT WITH ITS NAME (sec 1800): in the Camera column it read as a camera's. */
static void count_month(QTreeWidgetItem *month)
{
	month->setText(0, QStringLiteral("%1 (%2)").arg(month->data(0, ROLE_MONTH).toString()).arg(month->childCount()));
}

/* A ROW INTO ITS MONTH, one made where it is the month's first. */
void fzn_photo_view::place_row(QTreeWidgetItem *p)
{
	const QString key = p->data(0, ROLE_TAKEN).toString().left(7);
	int low = 0, high = m_tree->topLevelItemCount();

	while (low < high) {
		const int mid = (low + high) / 2;
		const QString its = m_tree->topLevelItem(mid)->child(0)->data(0, ROLE_TAKEN).toString().left(7);

		if (its == key)
			low = high = mid;
		else if (key.isEmpty() || (!its.isEmpty() && its > key))
			low = mid + 1;
		else
			high = mid;
	}
	QTreeWidgetItem *month = m_tree->topLevelItem(low);
	const bool its = month && month->child(0)->data(0, ROLE_TAKEN).toString().left(7) == key;
	if (!its)
		month = new_month(p);
	int at = 0, past = month->childCount();
	while (at < past) {
		const int mid = (at + past) / 2;

		if (sooner(month->child(mid), p))
			at = mid + 1;
		else
			past = mid;
	}
	month->insertChild(at, p);
	count_month(month);
	if (!its) {
		m_tree->insertTopLevelItem(low, month);
		month->setExpanded(true);
	}
}

void fzn_photo_view::unplace_row(QTreeWidgetItem *p)
{
	QTreeWidgetItem *month = p->parent();

	if (!month)
		return;
	month->removeChild(p);
	if (month->childCount())
		count_month(month);
	else
		delete month;
}

/* ITS THUMBNAIL AS IT WAS DRAWN, or one to read: a host's poll took each of them away, and
 * read them all again (sec 2199). A VIDEO HAS NONE: EXIF's is a photograph's. */
void fzn_photo_view::want_thumbnail(QTreeWidgetItem *p)
{
	const QByteArray root = p->data(0, ROLE_ROOT).toByteArray();
	const auto drawn = m_thumbs_drawn.constFind(root);

	if (!p->data(0, ROLE_HERE).toBool() || p->data(0, ROLE_VIDEO).toBool()) {
		no_thumbnail(root);
		p->setIcon(0, QIcon());
	} else if (drawn != m_thumbs_drawn.constEnd()) {
		p->setIcon(0, *drawn);
	} else if (!m_thumbs_wanted.contains(root)) {
		m_thumbs_wanted << root;
	}
}

void fzn_photo_view::no_thumbnail(const QByteArray &root)
{
	m_thumbs_drawn.remove(root);
	if (!m_thumbs_wanted.isEmpty() && m_thumbs_wanted.first() == root) {
		m_thumb_head.clear();
		m_thumb_past = false;
	}
	m_thumbs_wanted.removeOne(root);
}

/* WHAT CHANGED SINCE THE LAST ONE, sec 2206: every photograph's row was made again each time,
 * two seconds of the window for 20,000. */
bool fzn_photo_view::refresh()
{
	fzn_rpc_photo_list_t all;
	fzn_rpc_gone_t gone;
	fzn_keep_answer answer(m_status);

	memset(&all, 0, sizeof all);
	memset(&gone, 0, sizeof gone);
	if (fzn_rpc_photo_since(&m_rpc->c, m_since, &all, &gone) != FZN_RPC_OK) {
		m_status->setText(failed_words(m_rpc));
		fzn_keep_answer::said(m_status);
		m_refresh_failed = true;
		fzn_rpc_photo_list_release(&all);
		fzn_rpc_gone_release(&gone);
		return m_rpc->c.answered;
	}
	const bool whole = m_since->whole != 0;
	const bool regrouped = whole || m_since->every || m_since->groups != m_groups_at;
	if (!all.count && !gone.count && !regrouped && !m_refresh_failed) {
		fzn_rpc_photo_list_release(&all);
		fzn_rpc_gone_release(&gone);
		return true;
	}
	m_refresh_failed = false;
	/* EACH PICTURE ONCE, sec 1704: a copy another trumps -- a photograph
	 * saved again smaller -- is not shown again beside it; the library
	 * view's duplicates show every copy. None hidden where the node finds
	 * none. */
	if (regrouped) {
		uint8_t (*roots)[FZN_RPC_BLOB_HASH_LEN] = NULL;
		size_t n = 0;

		m_trumped.clear();
		if (fzn_rpc_library_trumped(&m_rpc->c, &roots, &n) == FZN_RPC_OK)
			for (size_t i = 0; i < n; i++)
				m_trumped.insert(QByteArray((const char *)roots[i], FZN_RPC_BLOB_HASH_LEN));
		free(roots);
		m_groups_at = m_since->groups;
	}
	const QByteArray kept = chosen() && chosen()->parent() ? chosen()->data(0, ROLE_ROOT).toByteArray() : QByteArray();
	/* A CHOSEN MONTH KEPT by what it says, as the music view keeps an
	 * album (sec 1487): a host's poll took the highlight away. */
	const QString kept_month = chosen() && !chosen()->parent() ? chosen()->data(0, ROLE_MONTH).toString() : QString();
	m_photo_filling = true;
	if (whole)
		fill_whole(all.entries, all.count);
	else
		fill_changed(all.entries, all.count, gone.roots, gone.count);
	fzn_rpc_photo_list_release(&all);
	fzn_rpc_gone_release(&gone);
	if (!m_thumbs_wanted.isEmpty())
		m_thumb_timer->start();
	/* THE ONES SHOWN, and the copies left out said quietly, with where they
	 * are (sec 1704). */
	const int shown = (int)m_by_root.size(), left_out = (int)m_left_out.size(), videos = m_videos;
	m_status->setText((!shown   ? tr("No photograph is catalogued yet.")
	                   : videos ? tr("%1 and %2.").arg(fzn_count_words((size_t)(shown - videos), "photograph", "photographs"), fzn_count_words((size_t)videos, "video", "videos"))
	                            : fzn_count_words((size_t)shown, "photograph", "photographs") + QLatin1Char('.'))
	                  + (left_out == 1  ? tr(" 1 more copy is in the library's duplicates.")
	                     : left_out > 1 ? tr(" %1 more copies are in the library's duplicates.").arg(left_out)
	                                    : QString()));
	m_filter_said.clear();
	QTreeWidgetItem *again = kept.isEmpty() ? nullptr : m_by_root.value(kept);
	for (int i = 0; !again && !kept_month.isEmpty() && i < m_tree->topLevelItemCount(); i++)
		if (m_tree->topLevelItem(i)->data(0, ROLE_MONTH).toString() == kept_month)
			again = m_tree->topLevelItem(i);
	if (again != chosen())
		m_tree->setCurrentItem(again);
	/* EVERY ROW ONLY where something is looked for. */
	if (whole || !m_find->text().trimmed().isEmpty())
		apply_filter();
	m_photo_filling = false;
	if (!chosen())
		show_chosen();
	answer.restore();
	date_follows_choice();
	return true;
}

void fzn_photo_view::fill_whole(const struct fzn_rpc_photo_entry *entries, size_t n)
{
	/* THE MONTHS A PERSON FOLDED KEPT FOLDED, sec 1736. */
	QSet<QString> folded;
	for (int i = 0; i < m_tree->topLevelItemCount(); i++)
		if (!m_tree->topLevelItem(i)->isExpanded())
			folded.insert(m_tree->topLevelItem(i)->data(0, ROLE_MONTH).toString());
	m_tree->clear();
	qDeleteAll(m_left_out);
	m_left_out.clear();
	m_thumbs_wanted.clear();
	m_thumb_head.clear();
	m_thumb_past = false;
	const QHash<QByteArray, QIcon> drawn_before = m_thumbs_drawn;
	m_thumbs_drawn.clear();
	m_by_root.clear();
	m_videos = 0;
	QList<QTreeWidgetItem *> order;
	order.reserve((qsizetype)n);
	for (size_t i = 0; i < n; i++) {
		auto *p = new QTreeWidgetItem;
		const QByteArray root((const char *)entries[i].root, 32);

		fill_row(p, &entries[i]);
		if (m_trumped.contains(root)) {
			delete m_left_out.value(root);
			m_left_out.insert(root, p);
			continue;
		}
		order << p;
	}
	std::sort(order.begin(), order.end(), sooner);
	/* EACH MONTH MADE WHOLE before the tree has it, which is told of each row otherwise. */
	QList<QTreeWidgetItem *> months, its;
	for (qsizetype i = 0; i < order.size(); i++) {
		QTreeWidgetItem *p = order[i];
		const QByteArray root = p->data(0, ROLE_ROOT).toByteArray();
		const bool here = p->data(0, ROLE_HERE).toBool() && !p->data(0, ROLE_VIDEO).toBool();
		const auto drawn = drawn_before.constFind(root);

		m_videos += p->data(0, ROLE_VIDEO).toBool();
		m_by_root.insert(root, p);
		if (here && drawn != drawn_before.constEnd()) {
			p->setIcon(0, *drawn);
			m_thumbs_drawn.insert(root, *drawn);
		} else if (here) {
			m_thumbs_wanted << root;
		}
		its << p;
		if (i + 1 == order.size()
		    || order[i + 1]->data(0, ROLE_TAKEN).toString().left(7) != p->data(0, ROLE_TAKEN).toString().left(7)) {
			months << new_month(its.first());
			months.last()->addChildren(its);
			count_month(months.last());
			its.clear();
		}
	}
	m_tree->insertTopLevelItems(0, months);
	m_tree->expandAll();
	for (int i = 0; !folded.isEmpty() && i < m_tree->topLevelItemCount(); i++)
		if (folded.contains(m_tree->topLevelItem(i)->data(0, ROLE_MONTH).toString()))
			m_tree->topLevelItem(i)->setExpanded(false);
}

void fzn_photo_view::fill_changed(const struct fzn_rpc_photo_entry *entries, size_t n, const uint8_t (*gone)[32],
                                  size_t gone_n)
{
	/* OUT OF WHERE IT IS SHOWN, the row still the caller's. */
	const auto out = [this](const QByteArray &root, bool thumbnail) {
		QTreeWidgetItem *p = m_by_root.take(root);

		if (!p)
			return m_left_out.take(root);
		unplace_row(p);
		m_videos -= p->data(0, ROLE_VIDEO).toBool();
		if (!thumbnail)
			no_thumbnail(root);
		return p;
	};
	const auto in = [this](const QByteArray &root, QTreeWidgetItem *p) {
		if (m_trumped.contains(root)) {
			m_left_out.insert(root, p);
			return;
		}
		m_by_root.insert(root, p);
		m_videos += p->data(0, ROLE_VIDEO).toBool();
		place_row(p);
		want_thumbnail(p);
	};

	for (size_t i = 0; i < gone_n; i++)
		delete out(QByteArray((const char *)gone[i], 32), false);
	for (size_t i = 0; i < n; i++) {
		const fzn_rpc_photo_entry_t *e = &entries[i];
		const QByteArray root((const char *)e->root, 32);
		QTreeWidgetItem *p = m_by_root.value(root);

		/* WHERE IT IS, unless its time or its month's order changed. */
		if (p && p->data(0, ROLE_TAKEN).toString() == QLatin1String(e->taken) && !m_trumped.contains(root)) {
			m_videos -= p->data(0, ROLE_VIDEO).toBool();
			fill_row(p, e);
			m_videos += p->data(0, ROLE_VIDEO).toBool();
			want_thumbnail(p);
			continue;
		}
		p = out(root, true);
		if (!p)
			p = new QTreeWidgetItem;
		fill_row(p, e);
		in(root, p);
	}
	/* THE COPIES LEFT OUT that no copy trumps now, and the other way. */
	QList<QByteArray> back, away;
	for (auto it = m_left_out.cbegin(); it != m_left_out.cend(); ++it)
		if (!m_trumped.contains(it.key()))
			back << it.key();
	for (const QByteArray &root : std::as_const(m_trumped))
		if (m_by_root.contains(root))
			away << root;
	for (const QByteArray &root : back)
		in(root, m_left_out.take(root));
	for (const QByteArray &root : away)
		in(root, out(root, false));
}

void fzn_photo_view::apply_filter()
{
	const QString text = m_find->text().trimmed();
	int left_all = 0, every = 0;

	for (int m = 0; m < m_tree->topLevelItemCount(); m++) {
		QTreeWidgetItem *month = m_tree->topLevelItem(m);
		int left = 0;

		for (int i = 0; i < month->childCount(); i++) {
			QTreeWidgetItem *p = month->child(i);
			const bool show = text.isEmpty() || p->data(0, ROLE_FIND).toString().contains(text, Qt::CaseInsensitive);

			p->setHidden(!show);
			left += show;
			every++;
		}
		month->setHidden(!left);
		left_all += left;
	}
	if (chosen() && chosen()->isHidden())
		m_tree->setCurrentItem(nullptr);
	if (text.isEmpty()) {
		if (!m_filter_said.isEmpty() && m_status->text() == m_filter_said)
			m_status->clear();
		m_filter_said.clear();
		return;
	}
	m_filter_said = left_all ? tr("%1 of %2 shown.").arg(left_all).arg(every) : tr("No photograph matches.");
	m_status->setText(m_filter_said);
	fzn_keep_answer::said(m_status);
}

/* THE CHOSEN PHOTOGRAPH READ AND SHOWN: its bytes through the play slices,
 * its size from its header before it is decoded, decoded at the preview's
 * size and turned as it says. */
void fzn_photo_view::show_chosen()
{
	QTreeWidgetItem *it = chosen();
	const bool photo = it && it->parent();

	/* EMPTIED TO BE FILLED AGAIN: what is shown waits for the row to come back. */
	if (!it && m_photo_filling)
		return;
	const QImage had = m_shown;
	const QByteArray had_root = m_shown_root;
	m_drawing->cancel();
	m_shown = QImage();
	m_shown_root.clear();
	m_picture->clear();
	fzn_let_press(m_fetch, photo ? !it->data(0, ROLE_HERE).toBool() : !not_here(it).isEmpty());
	m_fetch->setText(it && !photo ? tr("Get this month") : tr("Get it"));
	fzn_let_press(m_play_button, photo && it->data(0, ROLE_VIDEO).toBool() && (bool)m_play);
	fzn_let_press(m_adjust, photo);
	if (!photo)
		return;
	/* A VIDEO is played, not decoded here. */
	if (it->data(0, ROLE_VIDEO).toBool()) {
		m_status->setText(tr("A video: \"Play\" plays it."));
		return;
	}
	const QByteArray root = it->data(0, ROLE_ROOT).toByteArray();
	/* THE ONE SHOWN stays shown over a refresh, not read and decoded again (sec 2205). */
	if (!had.isNull() && had_root == root) {
		m_shown = had;
		m_shown_root = root;
		m_picture->setPixmap(QPixmap::fromImage(m_shown));
		return;
	}
	QByteArray bytes;
	fzn_rpc_library_play_resp_t *slice = (fzn_rpc_library_play_resp_t *)malloc(sizeof(*slice));
	if (!slice)
		return;
	uint64_t at = 0;
	for (;;) {
		if (fzn_rpc_library_play(&m_rpc->c, (const uint8_t *)root.constData(), at, FZN_RPC_LIBRARY_PLAY_MAX_SLICE,
		                         slice)
		    != FZN_RPC_OK) {
			m_status->setText(it->data(0, ROLE_HERE).toBool() ? failed_words(m_rpc)
			                                                  : tr("Not here yet: \"Get it\" asks another host."));
			free(slice);
			return;
		}
		if (slice->size > PHOTO_BYTES_MAX) {
			m_status->setText(tr("This photograph is too large to show."));
			free(slice);
			return;
		}
		if (slice->underrun) {
			m_status->setText(tr("Still arriving."));
			free(slice);
			return;
		}
		if (!slice->data_len)
			break;
		bytes.append((const char *)slice->data, (int)slice->data_len);
		at += slice->data_len;
		if (at >= slice->size)
			break;
	}
	free(slice);
	/* A LARGE ONE ON A THREAD OF ITS OWN, sec 2196, and shown when it is done if
	 * it is still the one chosen: another choice lets it go. */
	(void)m_drawing->start(bytes, QSize(PREVIEW_SIDE, PREVIEW_SIDE), true, [this, root](const fzn_picture_got &got) {
		m_shown = got.image;
		if (!m_shown.isNull())
			m_shown_root = root;
		if (!m_shown.isNull())
			m_picture->setPixmap(QPixmap::fromImage(m_shown));
		if (m_status->text() == tr("Reading it..."))
			m_status->clear();
		if (got.said == FZN_PICTURE_TOO_LARGE)
			m_status->setText(tr("This photograph is too large to show."));
		else if (got.said == FZN_PICTURE_PHONES || (got.said == FZN_PICTURE_DAMAGED && !m_shown.isNull()))
			m_status->setText(fzn_picture_words(got.said, false));
		else if (m_shown.isNull())
			m_status->setText(tr("This photograph could not be shown."));
	});
	if (m_drawing->running())
		m_status->setText(tr("Reading it..."));
}

/* THE CAMERA'S OWN SMALL PICTURE, null where it says it is a large one: a few
 * KB may say 8000 pixels a side, on the window's thread. */
static QImage small_jpeg(QByteArray bytes)
{
	QBuffer buf(&bytes);

	buf.open(QIODevice::ReadOnly);
	QImageReader reader(&buf, "JPG");
	const QSize size = reader.size();
	return size.isValid() && qMax(size.width(), size.height()) <= THUMB_CAMERA_MAX && !fzn_picture_plain(bytes).isEmpty()
	               ? reader.read()
	               : QImage();
}

/* A PICTURE TURNED AS EXIF'S ORIENTATION SAYS: 1 as it is; 2 and 4 mirrored;
 * 3 a half turn; 6 a quarter clockwise, 8 anticlockwise; 5 and 7 those,
 * mirrored. */
static QImage turned(const QImage &img, int orientation)
{
	QTransform t;
	bool mirror = orientation == 2 || orientation == 4 || orientation == 5 || orientation == 7;

	if (orientation == 3 || orientation == 4)
		t.rotate(180);
	else if (orientation == 6 || orientation == 5)
		t.rotate(90);
	else if (orientation == 8 || orientation == 7)
		t.rotate(270);
	QImage out = t.isIdentity() ? img : img.transformed(t);
	return mirror ? out.mirrored(true, false) : out;
}

/* `img` ON THE LINE of the photograph `root`, turned as its camera said where it
 * is not already. */
void fzn_photo_view::set_thumbnail(const QByteArray &root, const QImage &img, bool turn)
{
	QTreeWidgetItem *p = m_by_root.value(root);

	if (!p)
		return;
	p->setIcon(0, QIcon(QPixmap::fromImage(turned(img, turn ? p->data(0, ROLE_TURN).toInt() : 1)
	                                               .scaled(THUMB_SIDE, THUMB_SIDE, Qt::KeepAspectRatio,
	                                                       Qt::SmoothTransformation))));
	m_thumbs_drawn.insert(root, p->icon(0));
}

/* THE NEXT PHOTOGRAPH TO READ A THUMBNAIL OF brought first, sec 2205: of those in sight
 * while the view is, as 20000 of them read 64 KiB each for a list a person sees ten rows
 * of; a view that is not shown takes them in turn. Whether there is one. */
bool fzn_photo_view::next_thumbnail()
{
	if (m_thumbs_wanted.isEmpty())
		return false;
	if (!isVisible())
		return true;
	const int bottom = m_tree->viewport()->height();

	for (QTreeWidgetItem *it = m_tree->itemAt(0, 0); it && m_tree->visualItemRect(it).top() < bottom;
	     it = m_tree->itemBelow(it)) {
		const QByteArray root = it->data(0, ROLE_ROOT).toByteArray();

		if (it->parent() && it->icon(0).isNull() && m_thumbs_wanted.removeOne(root)) {
			m_thumbs_wanted.prepend(root);
			return true;
		}
	}
	return false;
}

/* ONE SLICE of the photograph whose small picture is being read, and no more, as
 * each is a wait for the node on the window's thread (sec 2199): false where
 * there is nothing to read now. `m_thumbs_done` counts the photographs done
 * with, whatever they came to. */
bool fzn_photo_view::thumbnail_step()
{
	const bool begun = !m_thumb_head.isEmpty() || m_thumb_past;

	if (m_thumbing->running() || (begun ? m_thumbs_wanted.isEmpty() : !next_thumbnail()))
		return false;
	const QByteArray root = m_thumbs_wanted.first();
	const auto slice = std::make_unique<fzn_rpc_library_play_resp_t>();

	if (fzn_rpc_library_play(&m_rpc->c, (const uint8_t *)root.constData(), (uint64_t)m_thumb_head.size(),
	                         FZN_RPC_LIBRARY_PLAY_MAX_SLICE, slice.get())
	    != FZN_RPC_OK) {
		/* NOT ANSWERED: read on at the next refresh, not asked for again at
		 * once and each time waited for. */
		m_thumb_head.clear();
		return false;
	}
	const bool some = !slice->underrun && slice->data_len;
	if (some)
		m_thumb_head.append((const char *)slice->data, (int)slice->data_len);
	const bool complete = (uint64_t)m_thumb_head.size() >= slice->size;
	/* THE FIRST 64 KiB, or the file where it is shorter; and where the camera's
	 * own is not in them, the rest of one not too large. */
	const bool head = complete || !some || (!m_thumb_past && m_thumb_head.size() >= (int)THUMB_HEAD);
	if (!head)
		return true;
	size_t off = 0, len = 0;
	QImage img;
	if (!m_thumb_past && fzn_media_exif_thumbnail((const uint8_t *)m_thumb_head.constData(), (size_t)m_thumb_head.size(), &off, &len))
		img = small_jpeg(m_thumb_head.mid((qsizetype)off, (qsizetype)len));
	if (img.isNull() && some && !complete && slice->size <= THUMB_DECODE_MAX) {
		m_thumb_past = true;
		return true;
	}
	const QByteArray whole = m_thumb_head;
	m_thumbs_wanted.removeFirst();
	m_thumb_head.clear();
	m_thumb_past = false;
	m_thumbs_done++;
	if (!img.isNull()) {
		set_thumbnail(root, img, true);
	} else if (!complete) {
		/* NONE, and not looked for again. */
		m_thumbs_drawn.insert(root, QIcon());
	} else {
		/* TURNED AS IT IS READ, and a large one on a thread of its own; the
		 * next is read once it is done. */
		(void)m_thumbing->start(whole, QSize(THUMB_SIDE, THUMB_SIDE), true, [this, root](const fzn_picture_got &got) {
			if (got.image.isNull())
				m_thumbs_drawn.insert(root, QIcon());
			else
				set_thumbnail(root, got.image, false);
			if (!m_thumbs_wanted.isEmpty())
				m_thumb_timer->start();
		});
	}
	return !m_thumbs_wanted.isEmpty();
}

int fzn_photo_view::read_thumbnails(int n)
{
	const int before = m_thumbs_done;

	while (m_thumbs_done - before < n && thumbnail_step())
		;
	return m_thumbs_done - before;
}

bool fzn_photo_view::has_thumbnail(int row) const
{
	const QList<QTreeWidgetItem *> rows = shown();
	return row >= 0 && row < rows.size() && !rows[row]->icon(0).isNull();
}

void fzn_photo_view::set_find(const QString &text) { m_find->setText(text); }

QTreeWidgetItem *fzn_photo_view::chosen() const { return m_tree->currentItem(); }

QList<QTreeWidgetItem *> fzn_photo_view::shown() const
{
	QList<QTreeWidgetItem *> out;
	for (int m = 0; m < m_tree->topLevelItemCount(); m++) {
		QTreeWidgetItem *month = m_tree->topLevelItem(m);
		if (month->isHidden())
			continue;
		out << month;
		for (int i = 0; i < month->childCount(); i++)
			if (!month->child(i)->isHidden())
				out << month->child(i);
	}
	return out;
}

void fzn_photo_view::select(int row)
{
	const QList<QTreeWidgetItem *> rows = shown();
	m_tree->setCurrentItem(row >= 0 && row < rows.size() ? rows[row] : nullptr);
}

/* A MONTH'S PHOTOGRAPHS THAT ARE NOT HERE, those shown. */
QList<QByteArray> fzn_photo_view::not_here(const QTreeWidgetItem *month) const
{
	QList<QByteArray> out;

	for (int i = 0; month && i < month->childCount(); i++)
		if (!month->child(i)->isHidden() && !month->child(i)->data(0, ROLE_HERE).toBool())
			out << month->child(i)->data(0, ROLE_ROOT).toByteArray();
	return out;
}

bool fzn_photo_view::fetch_month(QTreeWidgetItem *month)
{
	struct many { QList<QByteArray> roots; int at = 0, did = 0; QString why; };
	auto st = std::make_shared<many>();

	st->roots = not_here(month);
	if (st->roots.isEmpty())
		return false;
	return m_work->start([this, st]() {
		fzn_rpc_blob_fetch_resp_t out;

		if (fzn_rpc_blob_fetch(&m_rpc->c, (const uint8_t *)st->roots[st->at].constData(), &out) == FZN_RPC_OK)
			st->did++;
		else if (st->why.isEmpty())
			st->why = failed_words(m_rpc);
		if (++st->at < st->roots.size()) {
			m_status->setText(tr("Asking: %1 of %2...").arg(st->at).arg(st->roots.size()));
			return (int)FZN_WORK_MORE;
		}
		const int left = (int)st->roots.size() - st->did;
		m_status->setText(tr("Getting %n from your other devices.", nullptr, st->did)
		                  + (left ? QLatin1Char(' ') + tr("%n could not be asked for: %1", nullptr, left).arg(st->why)
		                          : QString()));
		return (int)FZN_WORK_DONE;
	});
}

bool fzn_photo_view::fetch()
{
	QTreeWidgetItem *it = chosen();
	if (it && !it->parent() && !it->isHidden())
		return fetch_month(it);
	if (!it || !it->parent() || it->isHidden() || it->data(0, ROLE_HERE).toBool())
		return false;
	const QByteArray root = it->data(0, ROLE_ROOT).toByteArray();
	fzn_rpc_blob_fetch_resp_t out;
	if (fzn_rpc_blob_fetch(&m_rpc->c, (const uint8_t *)root.constData(), &out) != FZN_RPC_OK) {
		m_status->setText(failed_words(m_rpc));
		return false;
	}
	m_status->setText(tr("Getting it from another host."));
	m_fetching_said = m_status->text();
	m_fetching->follow(root, it->text(0));
	return true;
}

int fzn_photo_view::chosen_row() const
{
	return chosen() ? (int)shown().indexOf(chosen()) : -1;
}

QStringList fzn_photo_view::rows() const
{
	QStringList out;
	for (QTreeWidgetItem *it : shown()) {
		QStringList cells;
		const int n = it->parent() ? 5 : 2;
		for (int c = 0; c < n; c++)
			cells << it->text(c);
		out << (it->parent() ? QStringLiteral("  ") : QString()) + cells.join(QStringLiteral(" | "));
	}
	return out;
}

QImage fzn_photo_view::shown_picture() const { return m_shown; }

bool fzn_photo_view::play()
{
	QTreeWidgetItem *it = chosen();
	if (!it || !it->parent() || it->isHidden() || !it->data(0, ROLE_VIDEO).toBool() || !m_play)
		return false;
	m_play(it->data(0, ROLE_ROOT).toByteArray(), it->data(0, Qt::AccessibleTextRole).toString());
	return true;
}

QString fzn_photo_view::status() const { return m_status->text(); }

void fzn_photo_view::set_narrow(bool narrow)
{
	m_narrow_pinned = true;
	lay_narrow(narrow);
}

void fzn_photo_view::lay_narrow(bool narrow)
{
	m_narrow = narrow;
	for (int c : { 2, 3, 4 })
		m_tree->setColumnHidden(c, narrow);
	/* THE ONE LEFT BESIDE THE FIRST shares the width, rather than its
	 * contents' width squeezing the first. */
	m_tree->header()->setSectionResizeMode(1, narrow ? QHeaderView::Stretch : QHeaderView::ResizeToContents);
	/* WHEN, SIZE AND PLACE WHOLE: at their default width every date
	 * under a month was cut to "2023-0...", and a size or place with it,
	 * at 320 px and on a desktop alike (sec 1705's pass); each takes what
	 * it holds, and the camera or where-held the rest. */
	for (int c : { 0, 2, 3 })
		m_tree->header()->setSectionResizeMode(c, QHeaderView::ResizeToContents);
}

void fzn_photo_view::resizeEvent(QResizeEvent *event)
{
	QWidget::resizeEvent(event);
	if (!m_narrow_pinned && fzn_phone_layout(event->size().width()) != m_narrow)
		lay_narrow(!m_narrow);
}
