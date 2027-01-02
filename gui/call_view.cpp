/* Calls, as a widget: gui/call_view.h, sec 1142. */
#include "call_view.h"
#include <qtkit/qtkit_announce.h>
#include "compact.h"
#include "combo.h"
#include "day_words.h"
#include "face.h"
#include "plain_label.h"
#include <qtkit/qtkit_sheet.h>
#include <qtkit/qtkit_wrapping_check.h>
#include "keep_place.h"

#include "rpc_ask.h"
#include "own_way.h"
#include "let_press.h"
#include "tab_as_read.h"

#include <QByteArray>
#include <QCheckBox>
#include <QDateTime>
#include <QHBoxLayout>
#include <QHash>
#include <QLabel>
#include <QListWidget>
#include <QPushButton>
#include <QVBoxLayout>
#include <QVector>

#include <string.h>
#include <time.h>

#define ROLE_ID (Qt::UserRole)
#define ROLE_STATE (Qt::UserRole + 1)
/* A PAST CALL'S place among those held. */
#define ROLE_AT (Qt::UserRole + 2)

/* PAST CALLS asked for at a time. */
#define PAST_PAGE 50
/* How long the past calls are taken as read while nothing here says otherwise:
 * one missed on another device comes with no word of it. */
#define PAST_AGE_MS 30000

struct fzn_call_view::seen {
	QVector<QByteArray> ids;   /* each call's 16 hex */
	QVector<QString> who;      /* the other end, as said */
	QVector<uint8_t> state;    /* its state when last listed */
};

/* THE PAST CALLS HELD, newest first, each with its conversation as it is
 * opened, empty where no name is known for it. */
struct fzn_call_view::past_calls {
	QVector<fzn_rpc_call_past_of_t> calls;
	QStringList who, said;
	bool more = false;
};

static QString failed_words(const fzn_gui_rpc *r)
{
	return QString::fromUtf8(fzn_gui_rpc_silent(r));
}

static QString kinds_words(uint8_t kinds)
{
	return kinds == (FZN_RPC_AUDIO | FZN_RPC_VIDEO) ? QObject::tr("audio and video")
	       : kinds == FZN_RPC_VIDEO                 ? QObject::tr("video")
	                                                : QObject::tr("audio");
}

fzn_call_view::fzn_call_view(fzn_notebook_view_ask_t ask, void *ask_ctx, QWidget *parent)
    : QWidget(parent), m_rpc(new fzn_gui_rpc), m_faces(new fzn_faces(this, ask, ask_ctx, [this]() { draw_faces(); })),
      m_seen(new seen), m_held(new past_calls)
{
	fzn_gui_rpc_init(m_rpc, ask, ask_ctx);

	m_list = new QListWidget(this);
	m_list->setAccessibleName(tr("Calls"));
	m_answer = new QPushButton(tr("Answer"), this);
	m_decline = new QPushButton(tr("Decline"), this);
	m_hang_up = new QPushButton(tr("Hang up"), this);
	m_status = fzn_plain_label(this);
	qtkit_announce_changes(m_status);
	m_status->setWordWrap(true);

	/* NOTHING BUT "No call." WHEN THERE IS NONE, sec 1809: the empty list
	 * and three greyed buttons were a white box with nothing to do in it.
	 * The list and the buttons appear with the first call. */
	m_call_row = new QWidget(this);
	auto *row = new QHBoxLayout(m_call_row);
	row->setContentsMargins(0, 0, 0, 0); /* qtty-allow: the row lines up with the list, as a layout did */
	row->addWidget(m_answer);
	row->addWidget(m_decline);
	row->addWidget(m_hang_up);
	row->addStretch(1);
	auto *col = new QVBoxLayout(this);
	col->addWidget(m_list, 1);
	col->addWidget(m_call_row);
	col->addWidget(m_status);
	/* THE PAST ONES, sec 2155, under what is said of the live ones; hidden
	 * by a node that does not list them, or while there is none. */
	m_past_part = new QWidget(this);
	{
		auto *box = new QVBoxLayout(m_past_part);
		auto *acts = new QHBoxLayout;

		fzn_no_margins(box);
		m_missed = new qtkit_wrapping_check(tr("Missed only"), m_past_part);
		m_missed->setAccessibleName(tr("Show the missed calls only"));
		m_past = new QListWidget(m_past_part);
		m_past->setAccessibleName(tr("Past calls"));
		m_past->setWordWrap(true);
		m_none = fzn_plain_label(tr("No missed call."), m_past_part);
		m_back = new QPushButton(tr("Call back"), m_past_part);
		m_open = new QPushButton(tr("Open"), m_past_part);
		m_open->setAccessibleName(tr("Open the conversation this call was in"));
		m_older = new QPushButton(tr("Older"), m_past_part);
		m_older->setAccessibleName(tr("Show older calls"));
		acts->addWidget(m_back);
		acts->addWidget(m_open);
		acts->addWidget(m_older);
		acts->addStretch(1);
		box->addWidget(m_missed);
		box->addWidget(m_none);
		box->addWidget(m_past, 1);
		box->addLayout(acts);
	}
	m_past_part->hide();
	m_open->hide();
	col->addWidget(m_past_part, 2);
	connect(m_missed, &QCheckBox::toggled, [this]() { draw_past(); });
	connect(m_past, &QListWidget::currentRowChanged, [this](int r) { select_past(r); });
	/* A DOUBLE CLICK OPENS THE CONVERSATION and never rings: a slip must not
	 * call somebody. */
	connect(m_past, &QListWidget::itemActivated, [this]() { (void)open_conversation(); });
	qtkit_choose_by_screen_reader(m_past, nullptr);
	connect(m_back, &QPushButton::clicked, [this]() { (void)call_back(); });
	connect(m_open, &QPushButton::clicked, [this]() { (void)open_conversation(); });
	connect(m_older, &QPushButton::clicked, [this]() { (void)older(); });
	/* MORE CHOICES: how long a call rings here (sec 1717), read on opening. */
	m_more = new qtkit_wrapping_check(tr("More choices"), this);
	m_choices = new QWidget(this);
	{
		auto *box = new QVBoxLayout(m_choices);
		fzn_no_margins(box);
		auto *what = fzn_plain_label(tr("How long a call to you rings on this device before the caller is told "
		                                "there was no answer:"),
		                             m_choices);

		what->setWordWrap(true);
		m_ring = new fzn_combo_box(m_choices);
		m_ring->setAccessibleName(tr("How long a call rings"));
		box->addWidget(what);
		box->addWidget(m_ring);
	}
	m_choices->hide();
	col->addWidget(m_more);
	col->addWidget(m_choices);
	col->addStretch(0); /* takes the room only while the lists are hidden */
	m_list->hide();
	m_call_row->hide();
	connect(m_more, &QCheckBox::toggled, [this](bool on) {
		m_choices->setVisible(on);
		if (on)
			read_ring();
	});
	connect(m_ring, QOverload<int>::of(&QComboBox::activated), [this](int i) { (void)choose_ring(i); });

	connect(m_list, &QListWidget::currentRowChanged, [this](int r) { select(r); });
	/* A SCREEN READER CHOOSES TOO, sec 1423: its double tap only selects. */
	qtkit_choose_by_screen_reader(m_list, nullptr);
	connect(m_answer, &QPushButton::clicked, [this]() { answer(); });
	connect(m_decline, &QPushButton::clicked, [this]() { decline(); });
	connect(m_hang_up, &QPushButton::clicked, [this]() { hang_up(); });
	m_status->setText(tr("No call."));
	fzn_keep_answer::said(m_status); /* the view's own words, not an answer (sec 1225) */
	select(-1);
	select_past(-1);
	fzn_tab_as_read(this);
}

/* ---- every past call, sec 2155 ---------------------------------------------- */

/* WHEN, as a list of calls says it: the time today, the day and the time
 * before. */
static QString past_when(uint64_t started, uint32_t now)
{
	const QDateTime at = QDateTime::fromSecsSinceEpoch((qint64)started);
	const QDate today = QDateTime::fromSecsSinceEpoch((qint64)now).date();
	const QString time = at.toString(QStringLiteral("HH:mm"));

	return at.date() == today ? time : fzn_day_words(at.date(), today) + QLatin1Char(' ') + time;
}

bool fzn_call_view::refresh_past()
{
	/* AS MANY AS WERE SHOWN, and one more to know whether there are. */
	const int want = qMax(m_held->calls.size(), PAST_PAGE);
	QVector<fzn_rpc_call_past_of_t> got(want + 1);
	QHash<QByteArray, QString> names;
	fzn_rpc_peer_list_resp_t peers;
	fzn_rpc_group_list_resp_t groups;
	size_t n = 0;

	m_past_age.start();
	if (fzn_rpc_call_history_all(&m_rpc->c, 0, got.data(), (size_t)got.size(), &n) != FZN_RPC_OK) {
		/* A NODE OF BEFORE, or no answer, which the live calls say. What
		 * was shown stays. */
		return false;
	}
	/* EVERY NAME ASKED ONCE, however many calls there are. */
	memset(&peers, 0, sizeof peers);
	memset(&groups, 0, sizeof groups);
	if (n && fzn_rpc_peer_list(&m_rpc->c, &peers) == FZN_RPC_OK)
		for (size_t i = 0; i < peers.count; i++)
			names.insert(QByteArray((const char *)peers.entries[i].root_pubkey, 32), QString::fromUtf8(peers.entries[i].name));
	if (n && fzn_rpc_group_list(&m_rpc->c, &groups) == FZN_RPC_OK)
		for (size_t i = 0; i < groups.count; i++)
			names.insert(QByteArray((const char *)groups.entries[i].chat_id, 32),
			             QLatin1Char('@') + QString::fromUtf8(groups.entries[i].name));
	fzn_rpc_peer_list_release(&peers);
	fzn_rpc_group_list_release(&groups);
	m_held->more = (int)n > want;
	got.resize(qMin((int)n, want));
	m_held->calls = got;
	m_held->who.clear();
	m_held->said.clear();
	for (const fzn_rpc_call_past_of_t &p : got) {
		const QString who = names.value(QByteArray((const char *)p.whose, 32));
		const QString caller = p.call.has_caller ? names.value(QByteArray((const char *)p.call.caller, 32)) : QString();
		const QByteArray name = who.isEmpty() ? (p.is_group ? tr("a group") : tr("someone")).toUtf8()
		                                      : fzn_own_way(p.is_group ? who.mid(1) : who).toUtf8();
		char said[2 * FZN_RPC_PEER_NAME_MAX + 96] = "";

		(void)(p.is_group ? fzn_rpc_call_past_group_caller_words(&p.call, name.constData(), fzn_own_way(caller).toUtf8().constData(), said, sizeof said)
		                  : fzn_rpc_call_past_words(&p.call, name.constData(), said, sizeof said));
		m_held->who << who;
		m_held->said << QString::fromUtf8(said);
	}
	draw_past();
	return true;
}

/* THE ROWS, the reader's place among them kept. */
void fzn_call_view::draw_past()
{
	const uint32_t now = m_now ? m_now : (uint32_t)time(nullptr);
	const bool missed_only = m_missed->isChecked();
	fzn_keep_place place(m_past, 0, ROLE_ID);

	m_past->clear();
	for (int i = 0; i < m_held->calls.size(); i++) {
		const fzn_rpc_call_past_of_t &p = m_held->calls.at(i);
		const bool missed = p.call.outcome == FZN_RPC_CALL_MISSED;

		if (missed_only && !missed)
			continue;
		auto *item = new QListWidgetItem(QStringLiteral("%1  %2").arg(past_when(p.call.started, now), m_held->said.at(i)), m_past);
		item->setData(ROLE_ID, QByteArray(p.call.id, FZN_RPC_ID_HEX));
		item->setData(ROLE_AT, i);
		fzn_faces::of_row(item, m_held->who.at(i), QByteArray((const char *)p.whose, 32), p.is_group);
		/* A MISSED ONE STANDS OUT, by its weight: the words say it too. */
		if (missed) {
			QFont bold = m_past->font();
			bold.setBold(true);
			item->setFont(bold);
		}
	}
	m_faces->on_rows(m_past);
	m_past_part->setVisible(!m_held->calls.isEmpty());
	m_past->setVisible(m_past->count() > 0);
	m_none->setVisible(!m_past->count());
	m_older->setVisible(m_held->more);
	select_past(place.restore());
}

void fzn_call_view::set_missed_only(bool on) { m_missed->setChecked(on); }

bool fzn_call_view::older()
{
	if (!m_held->more)
		return false;
	QVector<fzn_rpc_call_past_of_t> &held = m_held->calls;
	const int had = held.size();

	held.resize(had + PAST_PAGE);
	if (!refresh_past()) {
		held.resize(had);
		m_status->setText(failed_words(m_rpc));
		return false;
	}
	return true;
}

void fzn_call_view::select_past(int row)
{
	QListWidgetItem *item = row >= 0 ? m_past->item(row) : nullptr;

	if (m_past->currentRow() != (item ? row : -1))
		m_past->setCurrentRow(item ? row : -1);
	const bool known = item && !m_held->who.value(item->data(ROLE_AT).toInt()).isEmpty();
	m_back->setEnabled(known);
	m_open->setEnabled(known);
}

bool fzn_call_view::call_back()
{
	const QListWidgetItem *item = m_past->currentItem();
	const int at = item ? item->data(ROLE_AT).toInt() : -1;
	const QString who = m_held->who.value(at);

	if (who.isEmpty())
		return false;
	/* WHOSE CALL IT WAS, by their key: the names beside the list are as old as it is. */
	const fzn_rpc_call_past_of_t &p = m_held->calls.at(at);
	const QByteArray key((const char *)p.whose, 32);

	return ring(fzn_gui_who(key, p.is_group, who), key, who, p.call.kinds & FZN_RPC_VIDEO);
}

bool fzn_call_view::open_conversation()
{
	const QListWidgetItem *item = m_past->currentItem();
	const QString who = item ? m_held->who.value(item->data(ROLE_AT).toInt()) : QString();

	if (who.isEmpty() || !m_on_open)
		return false;
	m_on_open(who);
	return true;
}

void fzn_call_view::on_open(std::function<void(const QString &conversation)> open)
{
	m_on_open = std::move(open);
	m_open->setVisible(m_on_open != nullptr);
}

QStringList fzn_call_view::past() const
{
	QStringList out;

	for (int i = 0; i < m_past->count(); i++)
		out << m_past->item(i)->text();
	return out;
}

/* ---- how long a call rings here, sec 1717 ---------------------------------------- */

/* The times offered, in seconds, beside the default -- as a phone's
 * "ring for" choice offers a handful rather than a number to type. */
static const int ring_times[] = { 15, 30, 45, 60, 90, 120 };

/* SECONDS FROM THE NODE'S WORDS: "45s", "2m", or bare seconds; 0 unread. */
static int ring_seconds(const char *v, size_t n)
{
	const QString t = QString::fromUtf8(v, (int)n).trimmed();
	bool ok = false;
	int s = t.left(t.size() - (t.endsWith(QLatin1Char('s')) || t.endsWith(QLatin1Char('m')) ? 1 : 0)).toInt(&ok);

	return ok ? (t.endsWith(QLatin1Char('m')) ? s * 60 : s) : 0;
}

void fzn_call_view::read_ring()
{
	fzn_rpc_config_get_resp_t got;

	memset(&got, 0, sizeof got);
	/* WHAT IS SHOWN STANDS where the node does not say (sec 2199). */
	if (fzn_rpc_config_get(&m_rpc->c, "call.ring", 9, &got) != FZN_RPC_OK) {
		m_status->setText(failed_words(m_rpc));
		m_ring->setCurrentIndex(m_ring_is);
		return;
	}
	m_ring_reading = true;
	m_ring->clear();
	/* THE DEFAULT SAID WITH WHAT IT IS NOW: set nowhere, the value read is
	 * the default; set, the default is the registry's 45 s. */
	const int now = ring_seconds(got.value, got.value_len);
	m_ring->addItem(got.set_at ? tr("Default (45 s)") : tr("Default (%1 s)").arg(now ? now : 45), 0);
	for (int t : ring_times)
		m_ring->addItem(tr("%1 s").arg(t), t);
	if (got.set_at && now) {
		if (m_ring->findData(now) < 0)
			m_ring->addItem(tr("%1 s").arg(now), now);
		m_ring->setCurrentIndex(m_ring->findData(now));
	} else {
		m_ring->setCurrentIndex(0);
	}
	m_ring_is = m_ring->currentIndex();
	m_ring_reading = false;
}

QStringList fzn_call_view::ring_choices() const
{
	QStringList out;

	for (int i = 0; i < m_ring->count(); i++)
		out << m_ring->itemText(i);
	return out;
}

int fzn_call_view::ring_chosen() const { return m_ring->currentIndex(); }

bool fzn_call_view::choose_ring(int choice)
{
	if (m_ring_reading || choice < 0 || choice >= m_ring->count())
		return false;
	const int seconds = m_ring->itemData(choice).toInt();
	const QByteArray v = QByteArray::number(seconds) + 's';
	const int rc = seconds ? fzn_rpc_config_set(&m_rpc->c, "call.ring", 9, v.constData(), (size_t)v.size(), nullptr,
	                                            0, nullptr)
	                       : fzn_rpc_config_clear(&m_rpc->c, "call.ring", 9);

	if (rc != FZN_RPC_OK) {
		m_status->setText(failed_words(m_rpc));
		read_ring();
		return false;
	}
	read_ring();
	m_status->setText(seconds ? tr("A call to you rings here for %1 s now.").arg(seconds)
	                          : tr("A call to you rings here for the default time now."));
	return true;
}

fzn_call_view::~fzn_call_view()
{
	delete m_faces;
	delete m_seen;
	delete m_held;
	delete m_rpc;
}

/* EVERY FACE DRAWN, the rows left where they are. */
void fzn_call_view::draw_faces()
{
	m_faces->on_rows(m_list);
	m_faces->on_rows(m_past);
}

void fzn_call_view::picture_event(const QString &) { m_faces->picture_event(); }

void fzn_call_view::answer_binary(fzn_rpc_binary_answer_t answer, void *ctx) { m_faces->answer_binary(answer, ctx); }

bool fzn_call_view::refresh()
{
	fzn_rpc_entry_t live[FZN_RPC_CALLS_MAX];
	size_t n = 0, i;
	int k;
	seen now;
	fzn_keep_answer answer(m_status);

	if (fzn_rpc_calls(&m_rpc->c, live, FZN_RPC_CALLS_MAX, &n) != FZN_RPC_OK) {
		m_status->setText(failed_words(m_rpc));
		fzn_keep_answer::said(m_status);
		return false;
	}
	/* THE PERSON'S PLACE AND THEIR LAST ANSWER, kept across the refill
	 * (sec 1225). */
	fzn_keep_place place(m_list, 0, ROLE_ID);
	m_list->clear();
	for (i = 0; i < n; i++) {
		const fzn_rpc_entry_t *e = &live[i];
		char name[FZN_RPC_PEER_NAME_MAX + 1];
		QString who = e->has_user && fzn_rpc_user_name(&m_rpc->c, e->user, name, sizeof name)
		                      ? QString::fromUtf8(name)
		                      : tr("someone");
		/* A GROUP'S MEMBER WHO IS NO CONTACT, by what they call themselves (sec 2267). */
		const QString called = who == tr("someone") && e->has_user ? m_faces->called(QByteArray((const char *)e->user, 32)) : QString();
		if (!called.isEmpty())
			who = called;
		/* A GROUP'S CALL as the group's, sec 1984. */
		char group[FZN_RPC_PEER_NAME_MAX + 1];
		const bool in_group = e->has_group && fzn_rpc_group_name_of(&m_rpc->c, e->group, group, sizeof group);
		const QString g = in_group ? QString::fromUtf8(group) : QString();
		QString said = in_group ? (e->state == FZN_RPC_RINGING_IN
		                                   ? tr("%1 is calling everyone in %2 (%3)").arg(fzn_own_way(who), fzn_own_way(g), kinds_words(e->kinds))
		                           : e->state == FZN_RPC_RINGING_OUT ? tr("Calling everyone in %1...").arg(fzn_own_way(g))
		                                                             : tr("In a call in %1").arg(fzn_own_way(g)))
		               : e->state == FZN_RPC_RINGING_IN
		                       ? tr("%1 is calling (%2)").arg(fzn_own_way(who), kinds_words(e->kinds))
		               : e->state == FZN_RPC_RINGING_OUT ? tr("Calling %1...").arg(fzn_own_way(who))
		                                                 : tr("In a call with %1").arg(fzn_own_way(who));
		/* AND WHO ELSE A CALL OF SEVERAL RINGS, sec 2054: "bob is calling you
		 * and cleo", "Calling bob, cleo and someone else...". */
		char others[(FZN_RPC_OTHERS_MAX + 1) * (FZN_RPC_PEER_NAME_MAX + 2) + 48];
		const QByteArray first = (e->state == FZN_RPC_RINGING_IN ? tr("you") : fzn_own_way(who)).toUtf8();
		if (!in_group && e->others_total
		    && fzn_rpc_call_others_words(&m_rpc->c, e, first.constData(), others, sizeof others) > 0) {
			const QString all = QString::fromUtf8(others);

			said = e->state == FZN_RPC_RINGING_IN    ? tr("%1 is calling %2 (%3)").arg(fzn_own_way(who), all, kinds_words(e->kinds))
			       : e->state == FZN_RPC_RINGING_OUT ? tr("Calling %1...").arg(all)
			                                         : tr("In a call rung to %1").arg(all);
		}
		/* A RING NOT YET GOT THERE SAID SO, sec 1997. */
		if (e->state == FZN_RPC_RINGING_OUT && !e->reached)
			said = in_group ? tr("Calling everyone in %1: nobody reached yet...").arg(fzn_own_way(g))
			                : tr("Calling %1: not reached yet...").arg(fzn_own_way(who));
		/* WHO RINGS HERE HAS THEIR FACE, though it is the group's call; one rung from here,
		 * or up, has the group's mark. */
		const bool person = e->has_user && !(in_group && e->state != FZN_RPC_RINGING_IN);
		const QString named = !called.isEmpty() ? called.mid(1) : who == tr("someone") ? QString() : who;
		if (in_group)
			who = tr("%1 in %2").arg(fzn_own_way(who), fzn_own_way(g));
		auto *item = new QListWidgetItem(said, m_list);
		item->setData(ROLE_ID, QByteArray(e->id, FZN_RPC_ID_HEX));
		item->setData(ROLE_STATE, (int)e->state);
		if (person || in_group)
			fzn_faces::of_row(item, named, QByteArray((const char *)(person ? e->user : e->group), 32), !person);
		now.ids.append(QByteArray(e->id, FZN_RPC_ID_HEX));
		now.who.append(who);
		now.state.append(e->state);
	}
	m_faces->look();
	m_faces->on_rows(m_list);
	/* A CALL GONE FROM THE LIST HAS ENDED: said with why, sec 1082, and a
	 * missed one as missed, sec 1090. */
	QString ended;
	for (k = 0; k < m_seen->ids.size(); k++) {
		if (now.ids.contains(m_seen->ids.at(k)))
			continue;
		char reason[FZN_RPC_REASON_MAX + 1] = "";
		if (fzn_rpc_ended(&m_rpc->c, m_seen->ids.at(k).constData(), reason, sizeof reason) != FZN_RPC_OK
		    || !reason[0])
			continue; /* forgotten past its 30 s, or live again */
		ended = m_seen->state.at(k) == FZN_RPC_RINGING_IN && fzn_rpc_missed(reason)
		                ? tr("Missed call from %1.").arg(fzn_own_way(m_seen->who.at(k)))
		                : tr("The call with %1 ended: %2.")
		                          .arg(fzn_own_way(m_seen->who.at(k)), QString::fromUtf8(fzn_rpc_ended_words(reason)));
	}
	/* THE PAST ONES AGAIN once a call here has ended, and else now and then. */
	const bool one_gone = m_seen->ids != now.ids, none_before = m_seen->ids.isEmpty();
	*m_seen = now;
	if (one_gone || !m_past_age.isValid() || m_past_age.hasExpired(PAST_AGE_MS))
		(void)refresh_past();
	m_list->setVisible(n > 0);
	m_call_row->setVisible(n > 0);
	m_status->setText(!ended.isEmpty() ? ended : n ? QString() : tr("No call."));
	/* The call chosen, else the first; a call that ended is said over
	 * any older answer. */
	const int chosen = place.restore();
	/* THE FIRST ONLY WHERE THERE WAS NO CALL: with the chosen one ended, Hang up
	 * went to whichever other stood first, as the person pressed it (sec
	 * 2199). They choose again. */
	select(chosen >= 0 ? chosen : n && none_before ? 0 : -1);
	if (ended.isEmpty())
		answer.restore();
	else
		fzn_keep_answer::said(m_status);
	return true;
}

bool fzn_call_view::call(const QString &contact, bool video)
{
	/* ONE CONTACT OR GROUP, a comma in its name escaped (sec 2037). */
	return ring(fzn_gui_one_callee(contact.toUtf8()), QByteArray(), contact, video);
}

bool fzn_call_view::ring(const QByteArray &who, const QByteArray &key, const QString &name, bool video)
{
	char id[FZN_RPC_ID_HEX + 1];
	if (fzn_rpc_ring(&m_rpc->c, who.constData(), (size_t)who.size(),
	                 video ? (uint8_t)(FZN_RPC_AUDIO | FZN_RPC_VIDEO) : (uint8_t)FZN_RPC_AUDIO, id)
	    != FZN_RPC_OK) {
		m_status->setText(fzn_gui_by_name(failed_words(m_rpc), key, name));
		return false;
	}
	refresh();
	return true;
}

void fzn_call_view::select(int row)
{
	QListWidgetItem *item = row >= 0 ? m_list->item(row) : nullptr;
	if (item && m_list->currentRow() != row)
		m_list->setCurrentRow(row);
	/* NOTHING CHOSEN CLEARS THE ROW TOO: an act reads the current row, and a
	 * refresh no longer clears it (sec 1225). */
	if (!item && m_list->currentRow() >= 0)
		m_list->setCurrentRow(-1);
	const int state = item ? item->data(ROLE_STATE).toInt() : 0;
	/* WHAT EACH STATE ALLOWS: a call ringing here is answered or declined;
	 * one ringing out or up is hung up. */
	fzn_let_press(m_answer, state == FZN_RPC_RINGING_IN);
	fzn_let_press(m_decline, state == FZN_RPC_RINGING_IN);
	fzn_let_press(m_hang_up, state == FZN_RPC_RINGING_OUT || state == FZN_RPC_UP);
}

bool fzn_call_view::respond(const char *what, int state)
{
	QListWidgetItem *item = m_list->currentItem();
	if (!item || item->data(ROLE_STATE).toInt() != state)
		return false;
	QByteArray id = item->data(ROLE_ID).toByteArray();
	if (fzn_rpc_respond(&m_rpc->c, id.constData(), what) != FZN_RPC_OK) {
		m_status->setText(failed_words(m_rpc));
		return false;
	}
	/* ANSWERED, EVERY OTHER CALL UP OR RINGING OUT ENDS, as in the call bar
	 * (sec 1997): left up, the one answered heard nobody. */
	if (!strcmp(what, "answer"))
		for (int i = 0; i < m_list->count(); i++) {
			QListWidgetItem *other = m_list->item(i);
			const int s = other->data(ROLE_STATE).toInt();
			const QByteArray o = other->data(ROLE_ID).toByteArray();

			if (other != item && (s == FZN_RPC_UP || s == FZN_RPC_RINGING_OUT))
				(void)fzn_rpc_respond(&m_rpc->c, o.constData(), "hangup");
		}
	refresh();
	return true;
}

bool fzn_call_view::answer() { return respond("answer", FZN_RPC_RINGING_IN); }

bool fzn_call_view::decline() { return respond("decline", FZN_RPC_RINGING_IN); }

bool fzn_call_view::hang_up()
{
	QListWidgetItem *item = m_list->currentItem();
	const int state = item ? item->data(ROLE_STATE).toInt() : 0;
	return respond("hangup", state == FZN_RPC_UP ? FZN_RPC_UP : FZN_RPC_RINGING_OUT);
}

QStringList fzn_call_view::calls() const
{
	QStringList out;
	for (int i = 0; i < m_list->count(); i++)
		out << m_list->item(i)->text();
	return out;
}

QString fzn_call_view::status() const { return m_status->text(); }
