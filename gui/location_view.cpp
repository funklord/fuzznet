/* Positions shared with this user, as a widget: gui/location_view.h, sec 1109. */
#include "location_view.h"
#include <qtkit/qtkit_announce.h>
#include "compact.h"
#include "plain_label.h"
#include "span_words.h"
#include <qtkit/qtkit_sheet.h>
#include "combo.h"
#include "phone_layout.h"
#include "keep_place.h"
#include <qtkit/qtkit_refill.h>

#include "rpc_ask.h"
#include "share_reach.h"
#include "compass_rose.h"
#include "heading_feed.h"

extern "C" {
#include "../location/geo.h"
}

#include <QCheckBox>
#include <QComboBox>
#include <QDesktopServices>
#include <QGuiApplication>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QPushButton>
#include <QResizeEvent>
#include <QTableWidget>
#include <QVBoxLayout>

#include <math.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* THE PHONE'S COLUMN, after the five a desktop shows (sec 1233). */
#define COL_PHONE 5

/* WHERE A POSITION COMES FROM, in a person's words (sec 1800): the host
 * names its source "gpsd" or "platform", and "taken every 30 s from
 * platform" reached the screen as it was. A name this view does not know
 * is said as the host gave it. */
static QString source_words(const QString &source)
{
	if (source == QLatin1String("platform"))
		return QObject::tr("this device's location service");
	if (source == QLatin1String("gpsd"))
		return QObject::tr("a GPS receiver, through gpsd");
	return source;
}

fzn_location_view::fzn_location_view(fzn_notebook_view_ask_t ask, void *ask_ctx, QWidget *parent)
    : QWidget(parent), m_rpc(new fzn_gui_rpc), m_now(0), m_mine{ 0, 0, 0, 0 }, m_have_mine(false)
{
	/* TOLD WHEN A HOST PINS THE LAYOUT, sec 1580. */
	fzn_phone_layout_watch(this);
	fzn_gui_rpc_init(m_rpc, ask, ask_ctx);

	m_own = fzn_plain_label(this);
	m_own->setWordWrap(true);
	m_table = new QTableWidget(0, 5, this);
	m_refill = new qtkit_refill(m_table, [this]() { (void)refresh(); });
	/* AND A SIXTH, FOR A PHONE, sec 1233: who, with how far and how long ago
	 * under it -- shown alone at a phone's width, where five columns cut
	 * every one of them. */
	m_table->setColumnCount(COL_PHONE + 1);
	m_table->setHorizontalHeaderLabels(
	        { tr("Contact"), tr("Where"), tr("How sure"), tr("When"), tr("From here"), tr("Contact") });
	m_table->setColumnHidden(COL_PHONE, true);
	m_table->setWordWrap(true);
	/* NO ROW NUMBERS: they were the first thing on a phone, and say nothing. */
	m_table->verticalHeader()->hide();
	fzn_compact_rows(m_table);
	m_table->horizontalHeader()->setStretchLastSection(true);
	/* ON ONE LINE AT A DESKTOP'S WIDTH: at its default width a position
	 * wrapped to two lines, and in a short table the second was cut
	 * (sec 1705's pass); who, where, how sure and when take what they
	 * hold, from here the rest. */
	for (int c = 0; c < 4; c++)
		m_table->horizontalHeader()->setSectionResizeMode(c, QHeaderView::ResizeToContents);
	m_table->setSelectionBehavior(QAbstractItemView::SelectRows);
	m_table->setSelectionMode(QAbstractItemView::SingleSelection);
	m_table->setEditTriggers(QAbstractItemView::NoEditTriggers);
	m_fetch = new QPushButton(tr("Ask where they are"), this);
	m_share = new QPushButton(tr("Share mine with them"), this);
	m_unshare = new QPushButton(tr("Stop sharing mine"), this);
	/* IN THE ORDER OF fzn_rpc_location_precision_t, so an index is a level. */
	m_precision = new fzn_combo_box(this);
	m_precision->addItems({ tr("Exactly"), tr("To about 1 km"), tr("To about 10 km") });
	m_precision->setAccessibleName(tr("How exactly they see your position"));
	/* HOW LONG POSITIONS ARE KEPT, sec 1610: each item's seconds its data,
	 * the default's 0 -- no rule at all. */
	m_keep = new fzn_combo_box(this);
	m_keep->addItem(tr("Default (as many as fit)"), 0u);
	m_keep->addItem(tr("A day"), 86400u);
	m_keep->addItem(tr("A week"), 7u * 86400u);
	m_keep->setAccessibleName(tr("How long positions are kept here"));
	m_keep_said = fzn_plain_label(this);
	m_keep_said->setWordWrap(true);
	m_refresh = new QPushButton(tr("Refresh"), this);
	m_map = new QPushButton(tr("Show on a map"), this);
	m_map->setAccessibleName(tr("Show the chosen contact's position on a map"));
	m_status = fzn_plain_label(this);
	qtkit_announce_changes(m_status);
	m_status->setWordWrap(true);

	/* THREE SHORT ROWS, sec 1120: the four buttons on one made the view 474
	 * px, past a folding phone's 320 px cover screen. Refresh beside this
	 * host's own line, since sec 1197's map button made the first row 324
	 * px (sec 1212). */
	m_table->setAccessibleName(tr("Positions shared with you"));
	auto *row = new QHBoxLayout;
	row->addWidget(m_fetch);
	row->addWidget(m_map);
	row->addStretch(1);
	auto *top = new QHBoxLayout;
	top->addWidget(m_own, 1);
	top->addWidget(m_refresh, 0, Qt::AlignTop);
	auto *grant = new QHBoxLayout;
	grant->addWidget(fzn_plain_label(tr("Share yours:"), this));
	grant->addWidget(m_precision, 1);
	auto *give = new QHBoxLayout;
	give->addWidget(m_share);
	give->addWidget(m_unshare);
	give->addStretch(1);
	auto *col = new QVBoxLayout(this);
	col->addLayout(top);
	col->addWidget(m_table, 1);
	/* THE ROSE, sec 1211, pointing at the contact chosen. */
	m_rose = new fzn_compass_rose(this);
	col->addWidget(m_rose, 0, Qt::AlignHCenter);
	m_feed = new fzn_heading_feed([this](double deg) { set_heading(deg); });
	if (!m_feed->active()) {
		delete m_feed;
		m_feed = nullptr;
	} else {
		/* READ ONLY WHILE ON SCREEN AND THE APPLICATION ACTIVE, sec 1233:
		 * fuzzypickles' 1830Z, a view built with the window for its badges
		 * read the compass for its whole life. */
		m_feed->stop();
		connect(qGuiApp, &QGuiApplication::applicationStateChanged, this,
		        [this](Qt::ApplicationState) { feed_track(); });
	}
	col->addLayout(row);
	col->addLayout(grant);
	col->addLayout(give);
	col->addWidget(m_status);
	auto *kept = new QHBoxLayout;
	kept->addWidget(fzn_plain_label(tr("Keep positions:"), this));
	kept->addWidget(m_keep, 1);
	col->addLayout(kept);
	col->addWidget(m_keep_said);
	/* MORE CHOICES, sec 1705: this device's position and what is shared by
	 * itself, kept from the first screen as a desktop's applet keeps them
	 * behind its settings. */
	m_more = new QCheckBox(tr("More choices"), this);
	m_choices = new QWidget(this);
	/* GPSD'S, by name: a phone's platform gives positions by itself, and a
	 * tick saying "keep this device's position" unticked beside "your
	 * position is taken every 30 s" read as a contradiction. */
	m_sample = new QCheckBox(tr("Read positions from gpsd"), m_choices);
	m_sample->setToolTip(tr("Read where this device is from gpsd, a GPS service on this computer; a phone gives "
	                        "its position by itself"));
	m_every = new fzn_combo_box(m_choices);
	m_every->addItems({ tr("Every 30 s (default)"), tr("Every 5 minutes"), tr("Every 15 minutes"), tr("Every hour") });
	m_every->setAccessibleName(tr("How often this device's position is kept"));
	m_share_new = new fzn_combo_box(m_choices);
	/* NO "(default)" ON "Not shared", sec 2117: a product's profile may share
	 * by default, so off is said as a choice and written as one. */
	m_share_new->addItems({ tr("Not shared"), tr("Shared exactly"), tr("Shared to about 1 km"),
	                        tr("Shared to about 10 km") });
	m_share_new->setAccessibleName(tr("What a new contact sees of your position"));
	m_follow = new QCheckBox(tr("Ask contacts' positions every 30 s"), m_choices);
	{
		auto *box = new QVBoxLayout(m_choices);
		fzn_no_margins(box);
		auto *often = new QHBoxLayout;
		auto *newc = new QHBoxLayout;

		box->addWidget(m_sample);
		often->addWidget(fzn_plain_label(tr("How often:"), m_choices));
		often->addWidget(m_every, 1);
		box->addLayout(often);
		newc->addWidget(fzn_plain_label(tr("New contacts:"), m_choices));
		newc->addWidget(m_share_new, 1);
		box->addLayout(newc);
		box->addWidget(m_follow);
	}
	m_choices->hide();
	col->addWidget(m_more);
	col->addWidget(m_choices);
	connect(m_more, &QCheckBox::toggled, [this](bool on) {
		m_choices->setVisible(on);
		if (on)
			read_choices();
	});
	/* A PERSON'S CHOICE ONLY, as the keep chooser's: never a refresh. */
	connect(m_sample, &QCheckBox::clicked, [this](bool on) { choose_sample(on); });
	connect(m_every, QOverload<int>::of(&QComboBox::activated), [this](int i) { choose_every(i); });
	connect(m_share_new, QOverload<int>::of(&QComboBox::activated), [this](int i) { choose_share_new(i); });
	connect(m_follow, &QCheckBox::clicked, [this](bool on) { choose_follow(on); });

	connect(m_table, &QTableWidget::currentCellChanged,
	        [this](int r, int, int, int) { select(r); });
	/* A SCREEN READER CHOOSES TOO, sec 1423: its double tap only selects. */
	qtkit_choose_by_screen_reader(m_table, nullptr);
	connect(m_fetch, &QPushButton::clicked, [this]() { fetch(); });
	connect(m_map, &QPushButton::clicked, [this]() { show_on_map(); });
	connect(m_share, &QPushButton::clicked, [this]() { share(true); });
	connect(m_unshare, &QPushButton::clicked, [this]() { share(false); });
	connect(m_refresh, &QPushButton::clicked, [this]() { refresh(); });
	/* A PERSON'S CHOICE ONLY: `activated`, never a refresh setting it. */
	connect(m_keep, QOverload<int>::of(&QComboBox::activated),
	        [this](int i) { set_keep(m_keep->itemData(i).toUInt()); });
	select(-1);
}

fzn_location_view::~fzn_location_view()
{
	delete m_feed;
	delete m_rpc;
}

void fzn_location_view::set_now(uint32_t utc_s) { m_now = utc_s; }

uint32_t fzn_location_view::now() const { return m_now ? m_now : (uint32_t)time(NULL); }

static QString failed_words(const fzn_gui_rpc *r) { return QString::fromUtf8(fzn_gui_rpc_silent(r)); }

/* HOW OLD, in the words a person reads: seconds, minutes, hours, days. */
static QString age_words(uint32_t now, uint32_t then)
{
	if (!then)
		return QObject::tr("unknown");
	if (then >= now)
		return QObject::tr("just now");
	uint32_t s = now - then;
	if (s < 60)
		return QObject::tr("%1 s ago").arg(s);
	if (s < 3600)
		return QObject::tr("%1 min ago").arg(s / 60);
	if (s < 86400)
		return QObject::tr("%1 h ago").arg(s / 3600);
	return QObject::tr("%1 days ago").arg(s / 86400);
}

static QString where_words(const fzn_rpc_location_show_entry_t *f)
{
	return QStringLiteral("%1, %2").arg(f->lat_e7 / 1e7, 0, 'f', 5).arg(f->lon_e7 / 1e7, 0, 'f', 5);
}

/* THE ACCURACY, the larger of east and north; a coarse fix said so. */
static QString sure_words(const fzn_rpc_location_show_entry_t *f)
{
	uint32_t m = f->acc_e_m > f->acc_n_m ? f->acc_e_m : f->acc_n_m;
	QString s = m ? QObject::tr("within %1 m").arg(m) : QObject::tr("unknown");
	return f->is_coarse ? QObject::tr("%1, coarse").arg(s) : s;
}

/* THE CHOICES AS THE NODE HOLDS THEM. A default is shown as the default:
 * choosing it clears the setting, so a later default reaches this device
 * (a config file records choices, not values). */
static const unsigned every_s[4] = { 0u, 300u, 900u, 3600u };

void fzn_location_view::read_choices()
{
	fzn_rpc_config_get_resp_t got;
	auto value = [this, &got](const char *key) {
		memset(&got, 0, sizeof got);
		return fzn_rpc_config_get(&m_rpc->c, key, strlen(key), &got) == FZN_RPC_OK
		               ? QString::fromUtf8(got.value, (int)got.value_len)
		               : QString();
	};
	const QString on = QStringLiteral("on");

	m_choices_reading = true;
	m_sample->setChecked(value("location.enabled") == on);
	{
		const unsigned s = value("location.every").toUInt();
		int i = 0;

		for (int k = 1; k < 4; k++)
			if (s == every_s[k])
				i = k;
		m_every->setCurrentIndex(i);
	}
	m_share_new->setCurrentIndex(value("location.share-new") != on
	                                     ? 0
	                                     : 1 + qBound(0, value("location.share-new-precision").toInt(), 2));
	m_follow->setChecked(value("location.follow") == on);
	m_choices_reading = false;
}

bool fzn_location_view::set_choice(const char *key, const QString &value)
{
	const QByteArray v = value.toUtf8();
	const int rc = value.isEmpty() ? fzn_rpc_config_clear(&m_rpc->c, key, strlen(key))
	                               : fzn_rpc_config_set(&m_rpc->c, key, strlen(key), v.constData(),
	                                                    (size_t)v.size(), nullptr, 0, nullptr);

	if (rc != FZN_RPC_OK)
		m_status->setText(tr("Not changed: %1").arg(QString::fromUtf8(m_rpc->c.error)));
	return rc == FZN_RPC_OK;
}

/* OFF IS WRITTEN, sec 2117, never a clear: a clear follows the default, which a
 * product's profile may make on, and a revision of it moves. A person who
 * turned their position off had it on again after an update. */
void fzn_location_view::choose_sample(bool on)
{
	const bool done = set_choice("location.enabled", on ? QStringLiteral("on") : QStringLiteral("off"));

	read_choices();
	/* WHAT IT DID, only where it did it: a refusal stays said. */
	if (done)
		m_status->setText(on ? tr("This device reads its position from gpsd now.")
		                     : tr("This device no longer reads its position from gpsd."));
}

void fzn_location_view::choose_every(int i)
{
	set_choice("location.every", i > 0 && i < 4 ? QString::number(every_s[i]) : QString());
	read_choices();
}

void fzn_location_view::choose_share_new(int i)
{
	bool done;

	if (i <= 0)
		done = set_choice("location.share-new", QStringLiteral("off"))
		       && set_choice("location.share-new-precision", QString());
	else
		done = set_choice("location.share-new-precision", i == 1 ? QString() : QString::number(i - 1))
		       && set_choice("location.share-new", QStringLiteral("on"));
	read_choices();
	if (done)
		m_status->setText(i <= 0 ? tr("A new contact is not shown your position unless you share it.")
		                         : tr("A new contact is shown your position, %1, the first time it becomes one.")
		                                   .arg(m_share_new->itemText(i).section(QLatin1Char(' '), 1).trimmed()));
}

void fzn_location_view::choose_follow(bool on)
{
	set_choice("location.follow", on ? QStringLiteral("on") : QStringLiteral("off"));
	read_choices();
}

bool fzn_location_view::samples() const { return m_sample->isChecked(); }
int fzn_location_view::every() const { return m_every->currentIndex(); }
int fzn_location_view::share_new() const { return m_share_new->currentIndex(); }

bool fzn_location_view::refresh()
{
	const uint32_t now = this->now();
	fzn_rpc_location_status_resp_t st;
	/* THE ANSWER TO THE PERSON'S LAST ACT -- "Asked alice where they
	 * are.", "was asked N s ago" -- stays across the refill, sec 1225;
	 * what the view said itself is said again. */
	fzn_keep_answer answer(m_status);

	/* NOTHING MOVES UNDER A FINGER, sec 1989: a newer fix reorders the
	 * table, so a refill between a press and its release let go on
	 * another person. It waits for the release, and is done then. */
	if (m_refill && m_refill->held()) {
		m_refill->ask();
		answer.restore();
		return true;
	}
	if (fzn_rpc_location_status(&m_rpc->c, &st) != FZN_RPC_OK) {
		m_status->setText(failed_words(m_rpc));
		fzn_keep_answer::said(m_status);
		return m_rpc->c.answered;
	}
	/* IN A PERSON'S WORDS, sec 1233: theirs, not the host's. */
	QString own = !st.configured ? tr("Your position is not being taken.")
	              : st.sampling  ? tr("Your position is taken every %1 s from %2.")
	                                      .arg(st.interval_s)
	                                      .arg(source_words(QString::fromUtf8(st.source, (int)st.source_len)))
	              : st.stopped_reason == FZN_RPC_LOCATION_STOPPED_UNREACHABLE
	                      ? tr("Your position cannot be taken: its source cannot be reached.")
	              /* NO REASON, NOTHING STOPPED: a host that never had a fix --
	               * no gpsd, a phone yet to hand one over -- was said to have
	               * a source that stopped (fuzzypickles' walk,
	               * 20261224T0251Z). */
	              : st.stopped_reason == FZN_RPC_LOCATION_STOPPED_NONE
	                      ? tr("Your position is to be taken, and none has come yet.")
	                      : tr("Your position is not being taken: its source has stopped.");
	/* THE PLATFORM'S REASON where it has one: "its source has stopped" said
	 * nothing to a phone whose person had refused it their position. */
	if (st.configured && !st.sampling && m_platform_reason) {
		const QString why = m_platform_reason();
		if (!why.isEmpty())
			own = tr("Your position is not being taken: %1").arg(why);
	}

	/* THIS HOST'S OWN NEWEST FIX, which every distance is measured from. */
	auto *mine = new fzn_rpc_location_show_resp_t;
	const fzn_rpc_location_show_entry_t *from = nullptr;
	if (fzn_rpc_location_show(&m_rpc->c, "", 0, mine) == FZN_RPC_OK && mine->count)
		from = &mine->entries[0];
	/* WHEN, AND HOW SURE, sec 1271: the coordinates are not a person's
	 * words, so they are the line's tooltip; a place's name waits for the
	 * map (sec 1267). */
	QString at;
	if (from) {
		const uint32_t m = from->acc_e_m > from->acc_n_m ? from->acc_e_m : from->acc_n_m;
		own += QLatin1Char(' ')
		       + (m ? tr("Your newest position was taken %1, within %2 m.").arg(age_words(now, from->utc_s)).arg(m)
		            : tr("Your newest position was taken %1.").arg(age_words(now, from->utc_s)));
		at = where_words(from);
	}
	m_have_mine = from != nullptr;
	if (from)
		m_mine = { from->lat_e7, from->lon_e7, from->utc_s,
		           from->acc_e_m > from->acc_n_m ? from->acc_e_m : from->acc_n_m };

	fzn_rpc_location_latest_t *latest = nullptr;
	size_t room = 0, count = 0;
	if (fzn_rpc_location_latest(&m_rpc->c, &latest, &room, &count) != FZN_RPC_OK) {
		m_status->setText(failed_words(m_rpc));
		fzn_keep_answer::said(m_status);
		free(latest);
		delete mine;
		return m_rpc->c.answered;
	}
	/* NO FIX OF ITS OWN, sec 1197: why no distance shows, said where it is
	 * missed -- and that a map needs none. */
	if (!from && count)
		own += QLatin1Char(' ')
		       + tr("With no position of yours, how far anyone is cannot be said -- turn "
		            "Location on, or give this device a source. Show on a map works without it.");
	m_own->setText(own);
	m_own->setToolTip(at);
	m_fixes.clear();
	/* THE ONE CHOSEN, kept by name across the refill (sec 1225): the rose
	 * keeps its target, and Ask and Show on a map stay pressable. */
	const QString was_chosen = chosen();
	fzn_keep_place place(m_table);
	m_table->setRowCount((int)count);
	for (size_t i = 0; i < count; i++) {
		const fzn_rpc_location_show_entry_t *f = &latest[i].fix;
		QString here = tr("--"), near;
		if (from) {
			double d = fzn_geo_distance_m(from->lat_e7, from->lon_e7, f->lat_e7, f->lon_e7);
			char text[32];
			fzn_geo_format_distance(text, sizeof text, d);
			here = near = QString::fromUtf8(text);
			/* A DIRECTION ONLY WHERE THE FIXES' ACCURACY LEAVES IT ONE. */
			double sure = (double)(from->acc_e_m > from->acc_n_m ? from->acc_e_m : from->acc_n_m)
			              + (double)(f->acc_e_m > f->acc_n_m ? f->acc_e_m : f->acc_n_m);
			/* AND IN DEGREES, sec 1197, beside the compass word. */
			if (fzn_geo_bearing_is_meaningful(d, sure)) {
				const double b = fzn_geo_bearing_deg(from->lat_e7, from->lon_e7, f->lat_e7, f->lon_e7);
				here += QLatin1Char(' ') + QString::fromUtf8(fzn_geo_compass_point(b))
				        + QStringLiteral(" %1").arg(b, 0, 'f', 0) + QString::fromUtf8("\xc2\xb0");
				near += QLatin1Char(' ') + QString::fromUtf8(fzn_geo_compass_point(b));
			}
		}
		m_fixes.insert(QString::fromUtf8(latest[i].name),
		               { f->lat_e7, f->lon_e7, f->utc_s, f->acc_e_m > f->acc_n_m ? f->acc_e_m : f->acc_n_m });
		m_table->setItem((int)i, 0, new QTableWidgetItem(QString::fromUtf8(latest[i].name)));
		m_table->setItem((int)i, 1, new QTableWidgetItem(where_words(f)));
		m_table->setItem((int)i, 2, new QTableWidgetItem(sure_words(f)));
		m_table->setItem((int)i, 3, new QTableWidgetItem(age_words(now, f->utc_s)));
		m_table->setItem((int)i, 4, new QTableWidgetItem(here));
		m_table->setItem((int)i, COL_PHONE,
		                 new QTableWidgetItem(QString::fromUtf8(latest[i].name) + QLatin1Char('\n')
		                                      + (near.isEmpty() ? age_words(now, f->utc_s)
		                                                        : tr("%1, %2").arg(near, age_words(now, f->utc_s)))));
		m_table->item((int)i, 0)->setData(Qt::UserRole, -2);
	}
	/* WHAT THIS HOST GRANTS EACH, sec 1119: -1 nothing, else the level; left
	 * unknown (-2) where the contacts or the grants could not be read, which
	 * says nothing rather than something wrong. */
	fzn_rpc_peer_list_resp_t peers;
	memset(&peers, 0, sizeof peers);
	if (fzn_rpc_peer_list(&m_rpc->c, &peers) == FZN_RPC_OK) {
		/* THE GRANTS UNREAD, sec 2024: each left unknown, not none. */
		const bool granted_read = fzn_rpc_peer_shares(&m_rpc->c, &peers) == FZN_RPC_OK;
		for (int r = 0; granted_read && r < m_table->rowCount(); r++) {
			QByteArray name = m_table->item(r, 0)->text().toUtf8();
			int level = -1;
			for (size_t k = 0; k < peers.count; k++)
				if (peers.entries[k].name_len == (size_t)name.size()
				    && !memcmp(peers.entries[k].name, name.constData(), (size_t)name.size()))
					level = peers.entries[k].share_location ? peers.entries[k].share_precision : -1;
			m_table->item(r, 0)->setData(Qt::UserRole, level);
		}
		/* EVERY CONTACT A ROW, sec 1119: one whose position does not reach
		 * this host can still be granted this host's, which needs a row to
		 * choose. Only ordinary contacts: one in a state is served nothing. */
		bool following_read = false;
		for (size_t k = 0; k < peers.count; k++) {
			const fzn_rpc_peer_list_entry_t *p = &peers.entries[k];
			QString name = QString::fromUtf8(p->name, (int)p->name_len);
			if (p->state != FZN_RPC_CONTACT_ACTIVE
			    || !m_table->findItems(name, Qt::MatchExactly).isEmpty())
				continue;
			/* FOLLOWING, the node asks every contact (sec 2016's words):
			 * read once, and only where somebody has no position. */
			if (!following_read) {
				fzn_rpc_config_get_resp_t got;
				memset(&got, 0, sizeof got);
				m_following = fzn_rpc_config_get(&m_rpc->c, "location.follow", 15, &got) == FZN_RPC_OK
				              && got.value_len == 2 && !memcmp(got.value, "on", 2);
				following_read = true;
			}
			int r = m_table->rowCount();
			m_table->setRowCount(r + 1);
			m_table->setItem(r, 0, new QTableWidgetItem(name));
			for (int k2 = 1; k2 < 5; k2++)
				m_table->setItem(r, k2, new QTableWidgetItem(QString()));
			m_table->setItem(r, COL_PHONE, new QTableWidgetItem(QString()));
			say_no_fix(r);
			m_table->item(r, 0)->setData(Qt::UserRole, !granted_read ? -2
			                                           : p->share_location ? (int)p->share_precision
			                                                               : -1);
		}
	}
	free(peers.entries);
	free(latest);
	delete mine;
	/* EVERY ROW ITS LINES' HEIGHT, the ones this refill made too: fitted
	 * only on a resize, a row added since kept one line, and on a phone a
	 * contact who shares nothing read "Dana..." (fuzzypickles, inbox
	 * 20261206T1900Z). */
	m_table->resizeRowsToContents();
	int chosen = place.restore();
	bool lost_now = false;
	/* THE ONE CHOSEN AND NOT IN THIS REFILL, sec 2025: the contacts
	 * unread, dan had no row, the first was chosen for the person and
	 * Share mine went to it. Nothing is chosen instead, said, and dan
	 * chosen again when a refill has him, unless the person chose since. */
	if (chosen >= 0) {
		m_lost_choice.clear();
	} else if (!m_lost_choice.isEmpty()) {
		const QList<QTableWidgetItem *> back = m_table->findItems(m_lost_choice, Qt::MatchExactly);
		for (QTableWidgetItem *it : back)
			if (it->column() == 0 && chosen < 0)
				chosen = it->row();
		if (chosen >= 0) {
			m_table->setCurrentCell(chosen, 0);
			m_lost_choice.clear();
		}
	} else if (place.had_choice() && !was_chosen.isEmpty()) {
		m_lost_choice = was_chosen;
		lost_now = true;
	}
	/* THE FIRST CONTACT CHOSEN when nobody is, sec 1233: Ask was greyed
	 * until a person guessed to tap a row. */
	if (chosen < 0 && m_lost_choice.isEmpty() && m_table->rowCount() > 0) {
		chosen = 0;
		m_table->setCurrentCell(0, 0);
	}
	m_status->setText(count ? QString() : tr("Nobody shares a position with you yet."));
	fzn_keep_answer::said(m_status);
	select(chosen);
	answer.restore();
	if (lost_now) {
		m_status->setText(tr("%1 is not in the list just now, so nothing is chosen; choose a contact again.")
		                          .arg(was_chosen));
		fzn_keep_answer::said(m_status);
	}
	keep_show();
	return true;
}


/* THE CHOICE AS THE HOST HOLDS IT, and the line saying what is kept: a
 * span not offered -- typed as a rule -- shown as a fourth item, so the
 * choice never claims a default that is not in force. */
void fzn_location_view::keep_show()
{
	auto *k = new fzn_rpc_location_keep_t;

	if (fzn_rpc_location_keep(&m_rpc->c, k) != FZN_RPC_OK) {
		m_keep_said->setText(tr("How long positions are kept could not be read: %1").arg(failed_words(m_rpc)));
		delete k;
		return;
	}
	m_keep_s = k->age_s;
	while (m_keep->count() > 3)
		m_keep->removeItem(3);
	int at = m_keep->findData(k->age_s);
	if (at < 0) {
		m_keep->addItem(tr("%1, as set").arg(fzn_span_words(k->age_s)), k->age_s);
		at = m_keep->count() - 1;
	}
	m_keep->setCurrentIndex(at);
	QString said = k->age_s ? tr("Your positions and your contacts' are kept here for %1.").arg(fzn_span_words(k->age_s))
	                        : tr("Your positions and your contacts' are kept here as many as there is room for.");
	/* WHERE ELSE A LIMIT COMES FROM: a rule of this host's own, or the
	 * estate's, which applies here too and which this choice cannot lift. */
	if (!k->age_s && k->here[0])
		said += QLatin1Char(' ') + tr("A rule of this host's own applies: %1.").arg(QString::fromUtf8(k->here));
	if (k->estate[0])
		said += QLatin1Char(' ') + tr("The estate's rule applies too: %1.").arg(QString::fromUtf8(k->estate));
	m_keep_said->setText(said);
	delete k;
}

bool fzn_location_view::set_keep(uint32_t age_s)
{
	if (fzn_rpc_location_keep_set(&m_rpc->c, age_s) != FZN_RPC_OK) {
		const QString why = failed_words(m_rpc);

		/* THE CHOICE THERE WAS, shown again: the new one was not kept. */
		m_keep->setCurrentIndex(qMax(0, m_keep->findData(m_keep_s)));
		m_keep_said->setText(why.isEmpty() ? tr("The host would not keep that choice.") : why);
		return false;
	}
	keep_show();
	return true;
}

uint32_t fzn_location_view::keep() const { return m_keep_s; }

QString fzn_location_view::keep_said() const { return m_keep_said->text(); }

void fzn_location_view::select(int row)
{
	bool chosen = row >= 0 && row < m_table->rowCount();
	if (chosen && m_table->currentRow() != row)
		m_table->setCurrentCell(row, 0);
	/* NOTHING CHOSEN CLEARS THE ROW TOO: an act reads the current row, and a
	 * refresh no longer clears it (sec 1225). */
	if (!chosen && m_table->currentRow() >= 0)
		m_table->setCurrentCell(-1, -1);
	m_fetch->setEnabled(chosen);
	/* THE ROSE POINTS AT THE ONE CHOSEN, where a bearing means something. */
	{
		double b = 0.0;
		const QString who = chosen && m_table->item(row, 0) ? m_table->item(row, 0)->text() : QString();

		if (!who.isEmpty() && bearing_to(who, &b))
			m_rose->set_target(who, b);
		else
			m_rose->clear_target();
	}
	m_map->setEnabled(chosen && m_table->item(row, 0) && m_fixes.contains(m_table->item(row, 0)->text()));
	/* TOLD WHEN THE CHOICE CHANGES, not on every refresh (sec 1233). */
	{
		const QString now_chosen = chosen && m_table->item(row, 0) ? m_table->item(row, 0)->text() : QString();
		if (now_chosen != m_chosen_told) {
			m_chosen_told = now_chosen;
			if (m_on_chosen)
				m_on_chosen(now_chosen);
		}
	}
	m_share->setEnabled(chosen);
	m_unshare->setEnabled(chosen);
	if (!chosen || !m_table->item(row, 0))
		return;
	/* WHAT IS GRANTED NOW, read back rather than assumed (sec 1119). */
	int level = m_table->item(row, 0)->data(Qt::UserRole).toInt();
	QString who = m_table->item(row, 0)->text();
	if (level >= 0 && level < m_precision->count()) {
		m_precision->setCurrentIndex(level);
		m_status->setText(tr("You share your position with %1, %2.")
		                          .arg(who, m_precision->itemText(level).toLower()));
	} else if (level == -1) {
		m_status->setText(tr("You do not share your position with %1.").arg(who));
	}
	fzn_keep_answer::said(m_status);
}

void fzn_location_view::set_precision(int precision)
{
	if (precision >= 0 && precision < m_precision->count())
		m_precision->setCurrentIndex(precision);
}

int fzn_location_view::precision() const { return m_precision->currentIndex(); }

bool fzn_location_view::fetch()
{
	int row = m_table->currentRow();
	if (row < 0 || !m_table->item(row, 0))
		return false;
	const QString name = m_table->item(row, 0)->text();
	QByteArray who = name.toUtf8();
	/* TOO SOON, sec 1197: said with when they were asked, rather than a
	 * second question sent after the first is still on its way. */
	const uint32_t at = now();
	const uint32_t asked = m_asked.value(name, 0);
	if (asked && at - asked < FZN_LOCATION_VIEW_ASK_GAP_S) {
		m_status->setText(tr("%1 was asked %2 s ago; their answer comes in a round.").arg(name).arg(at - asked));
		return false;
	}
	if (fzn_rpc_location_fetch(&m_rpc->c, who.constData(), (size_t)who.size()) != FZN_RPC_OK) {
		m_status->setText(failed_words(m_rpc));
		return false;
	}
	m_asked.insert(name, at);
	m_status->setText(tr("Asked %1 where they are.").arg(name));
	if (!m_fixes.contains(name))
		say_no_fix(row);
	return true;
}

/* A CONTACT WITH NO POSITION HERE, sec 2016: "not shared with you" was
 * said of everybody with none, also of somebody who shares and was never
 * asked. Whether they share is known only by asking, so what is said is
 * what this host has done: not asked, asked a round ago or less, or asked
 * -- here or by following -- with nothing back. */
QString fzn_location_view::no_fix_words(const QString &name) const
{
	const uint32_t asked = m_asked.value(name, 0);

	if (asked && now() - asked < FZN_LOCATION_VIEW_ANSWER_S)
		return tr("asked; waiting for their answer");
	if (asked || m_following)
		return tr("asked; nothing came: not shared with you, or not reached");
	return tr("not asked yet: Ask where they are");
}

void fzn_location_view::say_no_fix(int row)
{
	QTableWidgetItem *name = m_table->item(row, 0), *where = m_table->item(row, 1),
	                 *phone = m_table->item(row, COL_PHONE);

	if (!name || !where || !phone)
		return;
	const QString said = no_fix_words(name->text());
	where->setText(said);
	phone->setText(name->text() + QLatin1Char('\n') + said);
}

bool fzn_location_view::share(bool on)
{
	int row = m_table->currentRow();
	if (row < 0 || !m_table->item(row, 0))
		return false;
	QByteArray who = m_table->item(row, 0)->text().toUtf8();
	int siblings = 0;
	if (fzn_rpc_location_share(&m_rpc->c, who.constData(), (size_t)who.size(), on ? 1 : 0,
	                           (uint8_t)m_precision->currentIndex(), &siblings)
	    != FZN_RPC_OK) {
		m_status->setText(failed_words(m_rpc));
		return false;
	}
	if (on)
		m_table->item(row, 0)->setData(Qt::UserRole, m_precision->currentIndex());
	else
		m_table->item(row, 0)->setData(Qt::UserRole, -1);
	/* HELD HERE ALONE, sec 2028: a device that may not write the estate's
	 * settings changes only its own share, and the others go on serving it. */
	if (!siblings)
		m_status->setText(fzn_share_here_only_words(QString::fromUtf8(who), on));
	else
		m_status->setText(on ? tr("%1 can see your position now, %2.")
		                               .arg(QString::fromUtf8(who), m_precision->currentText().toLower())
		                     : tr("%1 no longer sees your position.").arg(QString::fromUtf8(who)));
	return true;
}

/* THE ARROW FOR A BEARING, each owning the 45 degrees centred on it. */
static QString arrow(double bearing_deg)
{
	static const char *const glyphs[8] = { "\xe2\x86\x91", "\xe2\x86\x97", "\xe2\x86\x92", "\xe2\x86\x98",
		                               "\xe2\x86\x93", "\xe2\x86\x99", "\xe2\x86\x90", "\xe2\x86\x96" };
	double a = fmod(bearing_deg, 360.0);
	if (a < 0.0)
		a += 360.0;
	return QString::fromUtf8(glyphs[(int)((a + 22.5) / 45.0) % 8]);
}

bool fzn_location_view::badge_is_stale(const QString &name) const
{
	const auto it = m_fixes.constFind(name);
	if (it == m_fixes.constEnd())
		return false;
	/* A FIX WITH NO TIME IS STALE: nothing says it is current. */
	/* AHEAD OF THIS HOST'S CLOCK is fresh, not an age that wrapped. */
	return !it->utc_s || (now() > it->utc_s && now() - it->utc_s > FZN_LOCATION_VIEW_FRESH_S);
}

QString fzn_location_view::badge_for(const QString &name) const
{
	const auto it = m_fixes.constFind(name);
	if (it == m_fixes.constEnd())
		return QString();
	/* STALE, OR NOTHING TO MEASURE FROM: the age alone, no arrow -- a
	 * direction is as old as the distance it came with. */
	if (badge_is_stale(name) || !m_have_mine)
		return age_words(now(), it->utc_s);
	const double d = fzn_geo_distance_m(m_mine.lat_e7, m_mine.lon_e7, it->lat_e7, it->lon_e7);
	const double sure = (double)m_mine.sure_m + (double)it->sure_m;
	char text[32];
	if (d <= sure && sure > 0.0)
		return tr("here");
	if (fzn_geo_format_distance(text, sizeof text, d) != 0)
		return QString();
	if (!fzn_geo_bearing_is_meaningful(d, sure))
		return QString::fromUtf8(text);
	/* AS THE DEVICE IS HELD, where its heading is known (sec 1211). */
	return arrow(fzn_geo_bearing_deg(m_mine.lat_e7, m_mine.lon_e7, it->lat_e7, it->lon_e7)
	             - (m_have_heading ? m_heading : 0.0))
	       + QLatin1Char(' ') + QString::fromUtf8(text);
}

bool fzn_location_view::bearing_to(const QString &name, double *deg, double *metres) const
{
	const auto it = m_fixes.constFind(name);
	if (!deg || it == m_fixes.constEnd() || !m_have_mine || badge_is_stale(name))
		return false;
	const double d = fzn_geo_distance_m(m_mine.lat_e7, m_mine.lon_e7, it->lat_e7, it->lon_e7);
	if (!fzn_geo_bearing_is_meaningful(d, (double)m_mine.sure_m + (double)it->sure_m))
		return false;
	*deg = fzn_geo_bearing_deg(m_mine.lat_e7, m_mine.lon_e7, it->lat_e7, it->lon_e7);
	if (metres)
		*metres = d;
	return true;
}

QString fzn_location_view::chosen() const
{
	const int row = m_table->currentRow();
	return row >= 0 && m_table->item(row, 0) ? m_table->item(row, 0)->text() : QString();
}

void fzn_location_view::on_chosen(std::function<void(const QString &)> told) { m_on_chosen = told; }

void fzn_location_view::set_map_opener(std::function<bool(const QUrl &)> open) { m_open_map = open; }

bool fzn_location_view::heading_running() const { return m_feed && m_feed->running(); }

void fzn_location_view::feed_track()
{
	if (!m_feed)
		return;
	if (isVisible() && QGuiApplication::applicationState() == Qt::ApplicationActive)
		m_feed->start();
	else
		m_feed->stop();
}

void fzn_location_view::showEvent(QShowEvent *event)
{
	QWidget::showEvent(event);
	feed_track();
}

void fzn_location_view::hideEvent(QHideEvent *event)
{
	QWidget::hideEvent(event);
	feed_track();
}

void fzn_location_view::set_heading(double deg)
{
	m_heading = deg;
	m_have_heading = true;
	m_rose->set_heading(deg);
}

void fzn_location_view::clear_heading()
{
	m_have_heading = false;
	m_rose->clear_heading();
}

QUrl fzn_location_view::map_url(const QString &name) const
{
	const auto it = m_fixes.constFind(name);
	if (it == m_fixes.constEnd())
		return QUrl();
	const QString lat = QString::number(it->lat_e7 / 1e7, 'f', 7);
	const QString lon = QString::number(it->lon_e7 / 1e7, 'f', 7);
#ifdef Q_OS_ANDROID
	/* geo:0,0?q=LAT,LON(LABEL) puts a pin there in any maps app. */
	QUrl url(QStringLiteral("geo:0,0"));
	url.setQuery(QStringLiteral("q=%1,%2(%3)").arg(lat, lon, name));
	return url;
#else
	return QUrl(QStringLiteral("https://www.openstreetmap.org/?mlat=%1&mlon=%2#map=15/%1/%2").arg(lat, lon));
#endif
}

bool fzn_location_view::show_on_map()
{
	const int row = m_table->currentRow();
	const QUrl url = row >= 0 && m_table->item(row, 0) ? map_url(m_table->item(row, 0)->text()) : QUrl();
	if (url.isEmpty() || !(m_open_map ? m_open_map(url) : QDesktopServices::openUrl(url))) {
		m_status->setText(url.isEmpty() ? tr("Their position has not reached this host.")
		                                : tr("Nothing here opens a map."));
		return false;
	}
	return true;
}

void fzn_location_view::resizeEvent(QResizeEvent *event)
{
	QWidget::resizeEvent(event);
	const bool narrow = fzn_phone_layout(event->size().width());
	/* A PHONE'S WIDTH, sec 1233: the one column with who, how far and how
	 * long ago, and no header over it; a desktop's, the five. */
	for (int c = 0; c < COL_PHONE; c++)
		m_table->setColumnHidden(c, narrow);
	m_table->setColumnHidden(COL_PHONE, !narrow);
	m_table->horizontalHeader()->setVisible(!narrow);
	m_table->resizeRowsToContents();
}

QString fzn_location_view::own() const { return m_own->text(); }

void fzn_location_view::set_platform_reason(std::function<QString()> reason) { m_platform_reason = std::move(reason); }

QStringList fzn_location_view::rows() const
{
	QStringList out;
	for (int i = 0; i < m_table->rowCount(); i++) {
		QStringList cells;
		for (int k = 0; k < COL_PHONE; k++)
			cells << m_table->item(i, k)->text();
		out << cells.join(QStringLiteral(" | "));
	}
	return out;
}

QString fzn_location_view::status() const { return m_status->text(); }
