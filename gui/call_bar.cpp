/* One line for the call that matters: call_bar.h, fuzznet sec 1238. */
#include "call_bar.h"
#include "face.h"
#include "plain_label.h"
#include "call_audio.h"
#include "call_going.h"
#include "call_people.h"
#include "clock_words.h"
#include "call_screen.h"
#include "contrast.h"
#include "hush.h"
#include "call_video.h"
#include "compact.h"
#include "menu_exec.h"
#include "screen_view.h"
#include "rpc_ask.h"
#include "phone_layout.h"
#include "own_way.h"
#include "tab_as_read.h"
#include <qtkit/qtkit_announce.h>

#include <QByteArray>
#include <QBoxLayout>
#include <QCloseEvent>
#include <QFontMetrics>
#include <QGuiApplication>
#include <QLabel>
#include <QMenu>
#include <QPainter>
#include <QPointer>
#include <QPixmap>
#include <QPushButton>
#include <QResizeEvent>
#include <QScreen>
#include <QTimer>

#include <algorithm>
#include <utility>

#include <string.h>
#include <time.h>

static QString elapsed_words(uint32_t s) { return fzn_clock_words(s); }

/* WHAT A CALL CARRIES, in the words of every line about it (sec 1491). */
static QString carries(int kinds)
{
	return (kinds & 3) == 3 ? QObject::tr("audio and video") : (kinds & 2) ? QObject::tr("video") : QObject::tr("audio");
}

/* A FONT SCALED, set in points or in pixels: on Android pointSizeF() is -1
 * and the font is in pixels, so scaling the points left the caller's name
 * at the line's own size (fuzzypickles 8de7f48e). */
static QFont scaled(QFont f, double by)
{
	if (f.pointSizeF() > 0)
		f.setPointSizeF(f.pointSizeF() * by);
	else if (f.pixelSize() > 0)
		f.setPixelSize((int)(f.pixelSize() * by + 0.5));
	else
		f.setPointSizeF(18.0);
	return f;
}

namespace {
/* A WINDOW OF THE BAR'S that tells it when a person closes it. */
class told_window : public QWidget {
public:
	explicit told_window(Qt::WindowFlags flags) : QWidget(nullptr, flags) {}
	std::function<void()> closed;
	/* THE SAME, as a new window of the display's. */
	void anew()
	{
		hide();
		destroy();
		show();
	}

protected:
	void closeEvent(QCloseEvent *event) override
	{
		/* LATER: what it does deletes this window. */
		event->ignore();
		if (closed)
			QTimer::singleShot(0, this, closed);
	}
};
} /* namespace */

/* THE GROUND OF THE LINE that says a screen is shown: a red white words read on
 * at 6 to 1, as whoever shows theirs is to see it without looking for it. */
#define SHOWN_STYLE "background: #b3261e; color: white; padding: 4px;"

fzn_call_bar::fzn_call_bar(fzn_notebook_view_ask_t ask, void *ask_ctx, const QString &node_socket, QWidget *parent)
    : QWidget(parent), m_rpc(new fzn_gui_rpc), m_audio(new fzn_call_audio(ask, ask_ctx)),
      m_video(node_socket.isEmpty() ? nullptr : new fzn_call_video(node_socket, this)),
      m_faces(new fzn_faces(this, ask, ask_ctx, [this]() { draw_face(); }))
{
	fzn_gui_rpc_init(m_rpc, ask, ask_ctx);
	/* NAMED, so a host or a test finds each widget (sec 1491). */
	setObjectName(QStringLiteral("call_bar"));
	m_said = fzn_plain_label(this);
	m_said->setObjectName(QStringLiteral("call_bar_text"));
	m_said->setWordWrap(true);
	m_answer = new QPushButton(tr("Answer"), this);
	m_decline = new QPushButton(tr("Decline"), this);
	m_mute = new QPushButton(tr("Mute"), this);
	m_mute->setCheckable(true);
	m_speaker = new QPushButton(tr("Speaker"), this);
	m_speaker->setCheckable(true);
	m_camera = new QPushButton(tr("Camera"), this);
	m_camera->setCheckable(true);
	m_hang_up = new QPushButton(tr("Hang up"), this);
	m_answer->setObjectName(QStringLiteral("call_bar_answer"));
	m_decline->setObjectName(QStringLiteral("call_bar_decline"));
	m_mute->setObjectName(QStringLiteral("call_bar_mute"));
	m_speaker->setObjectName(QStringLiteral("call_bar_speaker"));
	m_camera->setObjectName(QStringLiteral("call_bar_camera"));
	m_hang_up->setObjectName(QStringLiteral("call_bar_hangup"));
	/* THE OTHER END'S PICTURE above the line, while a video call is up and
	 * one has come (sec 1262). */
	m_picture = fzn_plain_label(this);
	m_picture->setAlignment(Qt::AlignCenter);
	m_picture->setObjectName(QStringLiteral("call_bar_picture"));
	m_picture->setAccessibleName(tr("The other end's picture"));
	m_picture->hide();
	m_col = new QBoxLayout(QBoxLayout::TopToBottom, this);
	/* THIS DEVICE'S SCREEN SHOWN, above everything (sec 2182). */
	m_shown_row = new QWidget(this);
	m_shown_row->setObjectName(QStringLiteral("call_bar_shown"));
	m_shown_row->setSizePolicy(QSizePolicy::Preferred, QSizePolicy::Maximum);
	auto *shown_row = new QHBoxLayout(m_shown_row);
	fzn_no_margins(shown_row);
	m_shown = fzn_plain_label(m_shown_row);
	m_shown->setWordWrap(true);
	/* NO TITLE AS LONG AS IT IS keeps the bar wide: its words are fitted to it. */
	m_shown->setMinimumWidth(1);
	m_shown->setStyleSheet(QStringLiteral("QLabel { " SHOWN_STYLE " }"));
	m_unshow = new QPushButton(tr("Stop showing"), m_shown_row);
	m_unshow->setObjectName(QStringLiteral("call_bar_unshow"));
	shown_row->addWidget(m_shown, 1);
	shown_row->addWidget(m_unshow);
	m_shown_row->hide();
	m_col->addWidget(m_shown_row);
	m_theirs = new fzn_screen_view([this]() { return m_video ? m_video->their_screen() : QImage(); }, this);
	m_theirs->hide();
	m_col->addWidget(m_theirs, 1);
	m_col->addWidget(m_picture);
	/* WHO IS IN A CALL OF SEVERAL, sec 2350, in the place of the one picture. */
	m_people_shown = new fzn_call_people(
	        [this](const fzn_call_person &p, int px) {
		        return m_faces->face(p.name, p.mine ? fzn_faces::own() : p.key, px, devicePixelRatioF());
	        },
	        this);
	m_col->addWidget(m_people_shown);
	m_row = new QBoxLayout(QBoxLayout::LeftToRight);
	m_col->addLayout(m_row);
	/* WHO IT IS WITH, their picture or initial beside the words (sec 2225). */
	m_face = fzn_plain_label(this);
	m_face->setObjectName(QStringLiteral("call_bar_face"));
	m_face->setAlignment(Qt::AlignCenter);
	m_face->hide();
	m_named = new QWidget(this);
	m_named_row = new QBoxLayout(QBoxLayout::LeftToRight, m_named);
	fzn_no_margins(m_named_row);
	m_named_row->addWidget(m_face);
	m_named_row->addWidget(m_said, 1);
	m_row->addWidget(m_named, 1);
	/* DECLINE ON THE LEFT, ANSWER ON THE RIGHT, as a phone's own dialer
	 * has them -- side by side in the bar and on the screen alike. */
	/* WHAT ANSWER ENDS, above the two at a phone's width (sec 2101). */
	m_ending = fzn_plain_label(this);
	m_ending->setObjectName(QStringLiteral("call_bar_ending"));
	m_ending->setWordWrap(true);
	m_ending->hide();
	auto *choosing = new QVBoxLayout;
	choosing->addWidget(m_ending);
	auto *choose = new QHBoxLayout;
	choose->addWidget(m_decline);
	choose->addWidget(m_answer);
	choosing->addLayout(choose);
	m_row->addLayout(choosing);
	m_screen = new QPushButton(tr("Screen..."), this);
	m_screen->setToolTip(tr("Show them this screen, or one window of it"));
	m_screen->setAccessibleName(tr("Show my screen"));
	m_screen->setObjectName(QStringLiteral("call_bar_screen"));
	m_apart = new QPushButton(tr("Larger"), this);
	m_apart->setObjectName(QStringLiteral("call_bar_apart"));
	m_apart->setToolTip(tr("Their screen in a window of its own"));
	m_apart->hide();
	m_bring = new QPushButton(tr("Bring in..."), this);
	m_bring->setObjectName(QStringLiteral("call_bar_bring"));
	m_bring->setToolTip(tr("Ring somebody into this call, or once more"));
	m_end = new QPushButton(tr("End for everyone"), this);
	m_end->setObjectName(QStringLiteral("call_bar_end"));
	m_join = new QPushButton(tr("Join"), this);
	m_join->setObjectName(QStringLiteral("call_bar_join"));
	m_join->setAccessibleName(tr("Join the call under way"));
	m_later = new QPushButton(tr("Not now"), this);
	m_later->setObjectName(QStringLiteral("call_bar_later"));
	m_later->setAccessibleName(tr("Do not offer this call here"));
	for (QPushButton *b : { m_mute, m_speaker, m_camera, m_screen, m_apart, m_bring, m_end, m_hang_up, m_later, m_join })
		m_row->addWidget(b);
	m_more = new QBoxLayout(QBoxLayout::LeftToRight);
	m_col->addLayout(m_more);
	connect(m_bring, &QPushButton::clicked, [this]() { ask_bring_in(); });
	connect(m_end, &QPushButton::clicked, [this]() {
		/* ASKED FOR TWICE, as it is over for other people too. */
		if (m_end_again.confirmed(m_up_id + m_going_id)) {
			(void)end_for_all();
			return;
		}
		m_end->setText(tr("Press again to end it"));
		QTimer::singleShot(FZN_PRESS_AGAIN_S * 1000, m_end, [this]() { m_end->setText(tr("End for everyone")); });
	});
	connect(m_join, &QPushButton::clicked, [this]() { (void)join(); });
	connect(m_later, &QPushButton::clicked, [this]() { not_now(); });
	connect(m_screen, &QPushButton::clicked, [this]() { ask_screen(); });
	connect(m_unshow, &QPushButton::clicked, [this]() { stop_screen(); });
	connect(m_apart, &QPushButton::clicked, [this]() { set_apart(!apart()); });
	connect(m_answer, &QPushButton::clicked, [this]() { answer(); });
	connect(m_decline, &QPushButton::clicked, [this]() { decline(); });
	connect(m_hang_up, &QPushButton::clicked, [this]() { hang_up(); });
	connect(m_mute, &QPushButton::toggled, [this](bool on) { set_muted(on); });
	connect(m_speaker, &QPushButton::toggled, [this](bool on) { set_speaker(on); });
	/* WHAT THE SOUND DID THAT NOBODY SEES, to the host's log (sec 2100). */
	m_audio->on_log([this](const QString &line) { log(line); });
	/* THE CALL OVER, AS ITS SOUND HEARD (sec 2109): a refresh says so,
	 * where the bar had not heard the end itself. */
	m_audio->on_over([this]() { refresh(); });
	connect(m_camera, &QPushButton::toggled, [this](bool on) { set_camera(on); });
	if (m_video) {
		m_video->on_picture([this](const QImage &image) {
			m_remote = image;
			show_pictures();
		});
		m_video->on_own_picture([this](const QImage &image) {
			m_own = image;
			show_pictures();
		});
		m_video->on_screen_stopped([this]() { screen_ended(); });
		m_video->screen()->on_change([this]() { show_theirs(); });
	}
	/* EACH SECOND WHILE UP, the time said again, nothing asked. */
	m_ticker = new QTimer(this);
	m_ticker->setInterval(1000);
	QObject::connect(m_ticker, &QTimer::timeout, [this]() { tick(); });
	/* NOTHING OFFERED until a call is read (sec 1513): a node that cannot
	 * list calls left every button showing over an empty window. */
	for (QPushButton *b : { m_answer, m_decline, m_mute, m_speaker, m_camera, m_screen, m_bring, m_end, m_hang_up, m_later, m_join })
		b->hide();
	m_people_ticker = new QTimer(this);
	m_people_ticker->setInterval(FZN_CALL_BAR_PEOPLE_MS);
	QObject::connect(m_people_ticker, &QTimer::timeout, [this]() { show_people(); });
	fzn_phone_layout_watch(this);
	refresh();
	fzn_tab_as_read(this);
}

fzn_call_bar::~fzn_call_bar()
{
	/* THE VIDEO IS NO QObject, so `this` as its owner frees nothing: let
	 * go here, its channel closed and its camera with it, before the
	 * widget's children go. Unfreed, a bar closed mid-call held the
	 * node's media channel open (found by sancheck, sec 1712). Told of
	 * nothing any more: what it would say it to is going. */
	if (m_video) {
		m_video->on_screen_stopped(nullptr);
		m_video->screen()->on_change(nullptr);
	}
	delete m_strip;
	delete m_window;
	delete m_video;
	delete m_audio;
	delete m_faces;
	delete m_rpc;
}

uint32_t fzn_call_bar::now() const { return m_now ? m_now : (uint32_t)time(nullptr); }

/* THE CALL'S MEDIA, carried while it is up and only then. */
void fzn_call_bar::carry(const QString &id, bool up)
{
	if (!up) {
		m_audio->stop();
		if (m_video)
			m_video->stop();
		return;
	}
	/* A NEW CALL'S SPEAKER, chosen once as it comes up (sec 2100): a
	 * video call on the loudspeaker, a call of sound on the earpiece --
	 * the call before stopped first, so the choice is not said to it. */
	if (m_audio->running() && m_audio->id() != id)
		m_audio->stop();
	if (m_audio->can_choose_speaker() && m_speaker_begun != id) {
		m_speaker_begun = id;
		set_speaker((m_seen.value(id).kinds & 2) != 0);
	}
	/* THE SAME CALL: a microphone refused looked at again, sec 2100 --
	 * allowed in the phone's settings during the call, nobody heard the
	 * person for the rest of it (fuzzypickles' Android walk). */
	if (m_audio->id() != id || !m_audio->running()) {
		/* MUTE IS ONE CALL'S, sec 2229: the button stood at Unmute in the next
		 * one, whose microphone was on. The same call's sound started again
		 * is muted still, and before its first turn. */
		const bool muted = m_mute->isChecked() && m_mute_call == id;

		(void)m_audio->start(id, muted);
		set_muted(muted);
	} else
		m_audio->look_again();
	/* THE CAMERA IS ONE CALL'S, sec 2113: turned on in one call and
	 * another answered over it, the camera was on in the new one unasked
	 * -- "Stop camera", this end's picture up (fuzzypickles, Android 16)
	 * -- the button's state and the picture's wish both outliving their
	 * call. Off here as another call comes up; a video call turns it on
	 * again below, once, as each does. And the picture's channel is the
	 * new call's. */
	if (m_camera->isChecked() && m_camera_call != id) {
		log(tr("The camera was on for another call: it is off for this one until asked for."));
		set_camera(false);
	}
	if (m_video && m_video->running() && m_video->id() != id)
		m_video->stop();
	/* THE SCREEN IS THE CALL'S IT WAS CHOSEN FOR, sec 2182, and is not shown
	 * while the phone has a call of its own: nobody watches over it then. */
	if (screen_shown() && m_audio->away()) {
		stop_screen();
		m_unshown = tr("The phone has a call of its own: your screen is shown no more.");
		m_unshown_at = now();
		log(m_unshown);
	}
	if (m_video && !m_video->running())
		(void)m_video->start(id);
}

void fzn_call_bar::picture_event(const QString &) { m_faces->picture_event(); }

void fzn_call_bar::answer_binary(fzn_rpc_binary_answer_t answer, void *ctx) { m_faces->answer_binary(answer, ctx); }

/* LARGE WHILE IT RINGS OVER THE WHOLE SCREEN, two lines tall beside the words, and gone where
 * the call's own picture stands. */
void fzn_call_bar::draw_face()
{
	const bool shown = m_whose.size() == 32 && m_picture->isHidden() && m_people_shown->isHidden() && !m_theirs_shown;
	const int px = fontMetrics().height() * (m_screen_on ? 6 : 2);

	m_face->setPixmap(shown ? m_faces->face(m_who, m_whose, px, devicePixelRatioF()) : QPixmap());
	m_face->setAccessibleName(shown ? tr("The picture of %1").arg(fzn_own_way(m_who)) : QString());
	m_face->setVisible(shown);
	/* THE TWO IN THE MIDDLE TOGETHER over the whole screen. */
	const bool above = shown && m_screen_on;
	m_named_row->setStretchFactor(m_face, above ? 1 : 0);
	m_face->setAlignment(above ? Qt::AlignHCenter | Qt::AlignBottom : Qt::AlignCenter);
	m_said->setAlignment(above          ? Qt::AlignHCenter | Qt::AlignTop
	                     : m_screen_on ? Qt::AlignCenter
	                                   : Qt::AlignLeft | Qt::AlignVCenter);
}

bool fzn_call_bar::refresh()
{
	fzn_rpc_entry_t live[FZN_RPC_CALLS_MAX];
	size_t n = 0, i;
	const uint32_t t = now();
	QHash<QString, seen> was = m_seen;

	if (fzn_rpc_calls(&m_rpc->c, live, FZN_RPC_CALLS_MAX, &n) != FZN_RPC_OK)
		return false;
	/* THE ONE THAT MATTERS: ringing here, then up, then ringing out. */
	const fzn_rpc_entry_t *chosen = nullptr, *up = nullptr;
	m_seen.clear();
	for (i = 0; i < n; i++) {
		const fzn_rpc_entry_t *e = &live[i];
		const QString id = QString::fromLatin1(e->id);
		char name[FZN_RPC_PEER_NAME_MAX + 1];
		/* WHOM THIS WINDOW RANG, where the node names no user (sec 1491). */
		QString who = e->has_user && fzn_rpc_user_name(&m_rpc->c, e->user, name, sizeof name)
		                      ? QString::fromUtf8(name)
		                      : m_rung.value(id);
		/* A GROUP'S MEMBER WHO IS NO CONTACT, by what they call themselves (sec 2267). */
		if (who.isEmpty() && e->has_user)
			who = m_faces->called(QByteArray((const char *)e->user, 32));
		if (who.isEmpty())
			who = tr("someone");
		const auto before = was.constFind(id);
		const uint32_t up_at = e->state == FZN_RPC_UP
		                               ? (before != was.constEnd() && before->state == FZN_RPC_UP ? before->up_at : t)
		                               : 0u;
		/* A GROUP'S CALL said as the group's (sec 1984): named once, kept
		 * while the call lives. */
		QString group = before != was.constEnd() ? before->group : QString();
		if (e->has_group && group.isEmpty()
		    && fzn_rpc_group_name_of(&m_rpc->c, e->group, name, sizeof name))
			group = QString::fromUtf8(name);

		/* WHO ELSE A CALL OF SEVERAL RINGS, sec 2054: told nothing, each one
		 * rung read "ada is calling you" until the others joined. */
		QString others;
		if (e->others_total) {
			char said[(FZN_RPC_OTHERS_MAX + 1) * (FZN_RPC_PEER_NAME_MAX + 2) + 48];
			/* "you and bo" where it rings here, "bo and cy" where rung from here. */
			const QByteArray first = (e->state == FZN_RPC_RINGING_IN ? tr("you") : fzn_own_way(who)).toUtf8();

			if (fzn_rpc_call_others_words(&m_rpc->c, e, first.constData(), said, sizeof said) > 0)
				others = QString::fromUtf8(said);
		}
		/* ASKED ONCE, AS IT BEGINS TO RING: a node that does not say has it ring. */
		bool hushed = before != was.constEnd() && before->hushed;
		if (before == was.constEnd() && e->state == FZN_RPC_RINGING_IN) {
			fzn_rpc_quiet_t q;
			const int rc = fzn_rpc_quiet(&m_rpc->c, e->has_group ? e->group : e->has_user ? e->user : nullptr, &q);

			hushed = rc == FZN_RPC_OK && q.why != FZN_RPC_QUIET_HEARD;
			if (hushed && m_log_told)
				m_log_told(tr("The call from %1 does not ring: do not disturb.").arg(who));
		}
		m_seen.insert(id, { who, e->state, up_at, e->kinds, group, others, hushed });
		/* ONE THAT RINGS ALOUD before one kept quiet. */
		auto rank = [this](const fzn_rpc_entry_t *of) {
			return of->state == FZN_RPC_RINGING_IN ? m_seen.value(QString::fromLatin1(of->id)).hushed ? 3 : 4
			       : of->state == FZN_RPC_UP       ? 2
			                                       : 1;
		};
		if (!chosen || rank(e) > rank(chosen))
			chosen = e;
		if (e->state == FZN_RPC_UP && !up)
			up = e;
	}
	/* A CALL GONE FROM THE LIST HAS ENDED: said as a person would (sec
	 * 1082, 1090), for a few seconds. */
	for (auto it = was.constBegin(); it != was.constEnd(); ++it) {
		char reason[FZN_RPC_REASON_MAX + 1] = "";
		const QByteArray id = it.key().toLatin1();

		if (m_seen.contains(it.key())
		    || fzn_rpc_ended(&m_rpc->c, id.constData(), reason, sizeof reason) != FZN_RPC_OK || !reason[0])
			continue;
		const QString why = QString::fromUtf8(reason);
		const QString words = QString::fromUtf8(fzn_rpc_ended_words(reason));
		/* CROSSED BY ONE RUNG THE OTHER WAY, sec 1997: the two who rang each
		 * other at once are in the call that was answered, and this one is
		 * nothing to say -- logged only. */
		if (why == QLatin1String("crossed")) {
			log(tr("The call with %1 joined the one rung the other way at the same moment.").arg(it->who));
			continue;
		}
		/* A GROUP'S CALL ENDED, said as the group's (sec 1984). */
		if (!it->group.isEmpty()) {
			const QString &g = it->group;

			if (it->state == FZN_RPC_UP && m_left.contains(it.key())) {
				/* LEFT, sec 2350: it goes on, which "ended" denied. */
				log(tr("The call in %1 was left (%2), and goes on for the others.").arg(g, elapsed_words(t - it->up_at)));
				m_ended = tr("You left the call in %1 after %2.").arg(fzn_own_way(g), elapsed_words(t - it->up_at));
			} else if (it->state == FZN_RPC_UP) {
				log(tr("The call in %1 ended: %2 (%3).").arg(g, words, elapsed_words(t - it->up_at)));
				m_ended = why == QLatin1String("gone")
				                  ? tr("Call in %1 lost after %2: the other end went away.").arg(fzn_own_way(g), elapsed_words(t - it->up_at))
				                  : tr("Call in %1 ended, %2.").arg(fzn_own_way(g), elapsed_words(t - it->up_at));
			} else if (it->state == FZN_RPC_RINGING_IN && fzn_rpc_missed(reason)) {
				log(tr("Missed call from %1 in %2: %3.").arg(it->who, g, words));
				m_ended = tr("Missed call from %1 in %2.").arg(fzn_own_way(it->who), fzn_own_way(g));
				if (m_missed_told)
					m_missed_told(tr("%1 in %2").arg(fzn_own_way(it->who), fzn_own_way(g)), (it->kinds & 2) != 0);
			} else {
				log(tr("The call in %1 ended: %2.").arg(g, words));
				m_ended = it->state == FZN_RPC_RINGING_OUT && why == QLatin1String("declined")
				                  ? tr("Everyone rung in %1 declined.").arg(fzn_own_way(g))
				          : it->state == FZN_RPC_RINGING_OUT && why == QLatin1String("no-answer")
				                  ? tr("Nobody in %1 answered.").arg(fzn_own_way(g))
				          : it->state == FZN_RPC_RINGING_OUT && why == QLatin1String("unreachable")
				                  ? tr("Nobody in %1 could be reached.").arg(fzn_own_way(g))
				                  : tr("The call in %1: %2.").arg(fzn_own_way(g), words);
			}
			m_ended_at = t;
			continue;
		}
		/* THE REASON TO THE LOG, every ending (sec 1491): the bar says it
		 * as a person would, the log keeps why. */
		if (it->state == FZN_RPC_UP)
			log(tr("The call with %1 ended: %2 (%3).").arg(it->who, words, elapsed_words(t - it->up_at)));
		else if (it->state == FZN_RPC_RINGING_IN && fzn_rpc_missed(reason))
			log(tr("Missed call from %1: %2.").arg(it->who, words));
		else
			log(tr("The call with %1 ended: %2.").arg(it->who, words));
		/* AN END GONE SAID SO, sec 1997: "ended -- ended" for a node killed
		 * mid-call told nobody what had happened. */
		if (it->state == FZN_RPC_UP && m_left.contains(it.key()))
			m_ended = tr("You left the call with %1 after %2.").arg(fzn_own_way(it->who), elapsed_words(t - it->up_at));
		else if (it->state == FZN_RPC_UP && why == QLatin1String("gone"))
			m_ended = tr("Call with %1 lost after %2: their end went away.").arg(fzn_own_way(it->who), elapsed_words(t - it->up_at));
		else if (it->state == FZN_RPC_UP)
			m_ended = tr("Call with %1 ended, %2.").arg(fzn_own_way(it->who), elapsed_words(t - it->up_at));
		else if (it->state == FZN_RPC_RINGING_IN && fzn_rpc_missed(reason)) {
			m_ended = tr("Missed call from %1.").arg(fzn_own_way(it->who));
			/* TOLD ONCE, for the host's notice (sec 1262). */
			if (m_missed_told)
				m_missed_told(it->who, (it->kinds & 2) != 0);
		}
		else if (it->state == FZN_RPC_RINGING_OUT && why == QLatin1String("declined"))
			m_ended = tr("%1 declined.").arg(fzn_own_way(it->who));
		else if (it->state == FZN_RPC_RINGING_OUT && why == QLatin1String("busy"))
			m_ended = tr("%1 is busy.").arg(fzn_own_way(it->who));
		else if (it->state == FZN_RPC_RINGING_OUT && why == QLatin1String("no-answer"))
			m_ended = tr("%1 did not answer.").arg(fzn_own_way(it->who));
		else if (it->state == FZN_RPC_RINGING_OUT && why == QLatin1String("unreachable"))
			m_ended = tr("%1 could not be reached.").arg(fzn_own_way(it->who));
		else
			m_ended = tr("The call with %1: %2.").arg(fzn_own_way(it->who), QString::fromUtf8(fzn_rpc_ended_words(reason)));
		m_ended_at = t;
	}
	/* THE CALLER'S, or whom a call of two is with; none of a group's. */
	m_whose = chosen && chosen->has_user && (chosen->state == FZN_RPC_RINGING_IN || !chosen->has_group)
	                  ? QByteArray((const char *)chosen->user, 32)
	                  : QByteArray();
	look_checked();
	if (chosen)
		m_faces->look();
	m_id = chosen ? QString::fromLatin1(chosen->id) : QString();
	m_state = chosen ? chosen->state : 0;
	m_who = chosen ? m_seen.value(m_id).who : QString();
	m_group = chosen ? m_seen.value(m_id).group : QString();
	m_others = chosen ? m_seen.value(m_id).others : QString();
	m_kinds = chosen ? chosen->kinds : 0;
	m_reached = !chosen || chosen->reached;
	/* THE CALL UP CARRIED, whichever is shown: a second ringing here
	 * stopped the sound of the one up while it rang (fuzzypickles' media
	 * walk). */
	m_up_id = up ? QString::fromLatin1(up->id) : QString();
	for (auto it = m_left.begin(); it != m_left.end();)
		it = m_seen.contains(it.key()) ? std::next(it) : m_left.erase(it);
	/* IN IT AGAIN, wherever it was joined: losing it is news once more. */
	m_not_now.remove(m_up_id);
	ask_people();
	look_going();
	/* HUNG UP HERE, whatever the node said, sec 2028: a call the node still
	 * lists after Hang up carries no sound and no picture from this end. */
	for (auto it = m_hung.begin(); it != m_hung.end();)
		it = m_seen.contains(it.key()) ? std::next(it) : m_hung.erase(it);
	const bool hung = up && m_hung.contains(m_up_id);
	carry(m_up_id, up != nullptr && !hung);
	/* A VIDEO CALL STARTS WITH THE CAMERA ON, once: turned off, it stays
	 * off for the rest of the call (sec 1491). No call up, it goes off. */
	if (hung && m_camera->isChecked())
		set_camera(false);
	else if (m_video && up && !hung && (up->kinds & 2) && !m_camera_begun.contains(m_up_id)) {
		m_camera_begun.insert(m_up_id, true);
		set_camera(true);
	} else if (m_video && !up && m_camera->isChecked())
		set_camera(false);
	if (up || !m_going_id.isEmpty())
		m_ticker->start();
	else
		m_ticker->stop();
	show_pictures();
	show_people();
	/* WHAT WAS JUST REFUSED of a call offered, said before it. */
	const bool fresh = !m_refused.isEmpty() && t - m_refused_at < FZN_CALL_BAR_ENDED_S;
	if (chosen) {
		say_shown();
		m_ended.clear();
	} else if (!m_ended.isEmpty() && t - m_ended_at < FZN_CALL_BAR_ENDED_S) {
		const QString first = m_going_id.isEmpty() || !fresh ? m_ended : m_refused;

		m_said->setText(m_going_id.isEmpty() ? first : first + QLatin1Char(' ') + m_going_words);
	} else if (!m_going_id.isEmpty()) {
		m_ended.clear();
		m_said->setText(fresh ? m_refused + QLatin1Char(' ') + m_going_words : m_going_words);
	} else {
		m_ended.clear();
		m_said->clear();
	}
	/* ONE THAT GOES ON, as it is first offered: how long it has is said with it, and grows. */
	if (!chosen) {
		if (m_going_told != m_going_id)
			m_going_said = m_going_words;
		m_going_told = m_going_id;
		tell({ m_ended, fresh ? m_refused : QString(), m_going_id.isEmpty() ? QString() : m_going_said });
	}
	/* WHAT EACH STATE OFFERS: a call up keeps Mute and Hang up under one
	 * ringing here, and Answer says it ends the one up. */
	m_answer->setVisible(m_state == FZN_RPC_RINGING_IN);
	m_decline->setVisible(m_state == FZN_RPC_RINGING_IN);
	say_answer();
	m_mute->setVisible(up != nullptr);
	m_speaker->setVisible(up && m_audio->can_choose_speaker());
	m_camera->setVisible(up && m_video);
	/* NOT OFFERED where there is no screen that can be shown. */
	m_screen->setVisible(up && !hung && m_video && m_video->running() && !screen_shown() && fzn_screen_feed::offered());
	say_screen();
	show_theirs();
	m_hang_up->setVisible(up || m_state == FZN_RPC_RINGING_OUT);
	say_people_buttons();
	/* RINGING HERE: the host told as it starts and stops, and the bar a
	 * screen while it rings, where allowed (sec 1247). */
	const bool ringing = m_state == FZN_RPC_RINGING_IN && !m_seen.value(m_id).hushed;
	as_screen(ringing && m_screen_allowed);
	/* A VOICE MESSAGE THAT PLAYS is held for it, as it begins to ring here or there, sec 2321. */
	const bool heard = ringing || up || m_state == FZN_RPC_RINGING_OUT;
	if ((ringing && !m_ringing) || (heard && !m_heard))
		fzn_hush();
	m_heard = heard;
	if (ringing != m_ringing) {
		m_ringing = ringing;
		if (m_ringing_told)
			m_ringing_told(ringing);
	}
	draw_face();
	/* HIDDEN WHILE THERE IS NOTHING TO SAY. */
	setVisible(!m_said->text().isEmpty());
	return true;
}

/* ANSWER, WHILE ANOTHER CALL IS UP, says it ends that one. */
QString fzn_call_bar::answer_ending(const seen &up) const
{
	/* ONE OF SEVERAL goes on without this user (sec 2350). */
	if (goes_on())
		return up.group.isEmpty() ? tr("Answer and leave the call with %1").arg(up.who)
		                          : tr("Answer and leave the call in %1").arg(up.group);
	return up.group.isEmpty() ? tr("Answer and end the call with %1").arg(up.who)
	                          : tr("Answer and end the call in %1").arg(up.group);
}

/* AT A PHONE'S WIDTH, said as a sentence of its own: "Answer and end the
 * call with bo" on its button was cut at both ends in 411 dp and Decline
 * squeezed to a quarter (fuzzypickles, Android 13, sec 2101). */
QString fzn_call_bar::answer_ends(const seen &up) const
{
	if (goes_on())
		return up.group.isEmpty() ? tr("Answering leaves the call with %1.").arg(up.who)
		                          : tr("Answering leaves the call in %1.").arg(up.group);
	return up.group.isEmpty() ? tr("Answering ends the call with %1.").arg(up.who)
	                          : tr("Answering ends the call in %1.").arg(up.group);
}

void fzn_call_bar::say_answer()
{
	const bool ending = m_state == FZN_RPC_RINGING_IN && !m_up_id.isEmpty();
	const seen up = m_seen.value(m_up_id);

	m_answer->setText(ending && !m_phone ? answer_ending(up) : tr("Answer"));
	m_ending->setText(ending && m_phone ? answer_ends(up) : QString());
	m_ending->setVisible(ending && m_phone);
}

void fzn_call_bar::resizeEvent(QResizeEvent *event)
{
	QWidget::resizeEvent(event);
	const bool phone = fzn_phone_layout(event->size().width());
	if (phone != m_phone) {
		m_phone = phone;
		say_answer();
		place_words();
		show_theirs();
	}
	if (screen_shown())
		say_shown_row();
}

/* THE WORDS ABOVE THE BUTTONS AT A PHONE'S WIDTH, sec 2111: beside Mute,
 * Speaker, Camera and Hang up they had 60 pixels of 411, seven lines cut
 * at the top and the bottom with a long name or a notice (fuzzypickles,
 * Android 16). Beside them again at a desktop's. */
void fzn_call_bar::place_words()
{
	const bool beside = m_row->indexOf(m_named) >= 0;

	if (m_phone && beside) {
		m_row->removeWidget(m_named);
		m_col->insertWidget(m_col->indexOf(m_picture) + 1, m_named);
		/* AND A FIFTH BUTTON AND MORE under the four, which fill the width. */
		for (QPushButton *b : { m_screen, m_bring, m_end }) {
			m_row->removeWidget(b);
			m_more->addWidget(b);
		}
	} else if (!m_phone && !beside) {
		m_col->removeWidget(m_named);
		m_row->insertWidget(0, m_named, 1);
		for (QPushButton *b : { m_end, m_bring, m_screen }) {
			m_more->removeWidget(b);
			m_row->insertWidget(m_row->indexOf(m_camera) + 1, b);
		}
	}
}

/* THE CALL UP `id` IN WORDS: how long, and how this end is heard and what
 * is wrong, where the sound has said (sec 1491). */
/* WHETHER THEY ARE WHO THEY SAY, sec 2410, where this user compared numbers with them: asked once
 * for each the bar is about. */
void fzn_call_bar::look_checked()
{
	const QByteArray key = m_whose.toHex();
	fzn_rpc_contact_check_t k;

	if (m_whose == m_checked_for)
		return;
	m_checked_for = m_whose;
	m_checked = key.size() == 64 && fzn_rpc_contact_check(&m_rpc->c, key.constData(), (size_t)key.size(), &k) == FZN_RPC_OK && k.checked_s;
}

/* `who` AS THE BAR SAYS THEM, whose call is `id`. */
QString fzn_call_bar::said_of(const QString &who, const QString &id) const
{
	return m_checked && id == m_id ? tr("%1 (checked)").arg(fzn_own_way(who)) : fzn_own_way(who);
}

QString fzn_call_bar::up_words(const QString &id) const
{
	const seen s = m_seen.value(id);
	/* HUNG UP HERE AND STILL HELD, sec 2028: said, with what is off. */
	const auto hung = m_hung.constFind(id);
	if (hung != m_hung.constEnd())
		return s.group.isEmpty() ? tr("Hung up here, but the node still holds the call with %1: %2. Your microphone and "
		                              "camera are off; Hang up again to end it.")
		                                   .arg(fzn_own_way(s.who), *hung)
		                         : tr("Hung up here, but the node still holds the call in %1: %2. Your microphone and "
		                              "camera are off; Hang up again to end it.")
		                                   .arg(fzn_own_way(s.group), *hung);
	const QString what = carries(s.kinds);
	QString line = s.group.isEmpty() ? tr("In a call with %1 (%2), %3.").arg(said_of(s.who, id), what, elapsed_words(now() - s.up_at))
	                                 : tr("In a call in %1 (%2), %3.").arg(fzn_own_way(s.group), what, elapsed_words(now() - s.up_at));

	if (!m_audio->quality().isEmpty())
		line += QStringLiteral(" (%1)").arg(m_audio->quality());
	return line + up_news(id);
}

/* WHAT IS WRONG WITH THE CALL `id` that is up, or has changed in it: nothing, as a rule. Each after a
 * space. */
QString fzn_call_bar::up_news(const QString &id) const
{
	const seen s = m_seen.value(id);
	const QString trouble = !m_audio->trouble().isEmpty() ? m_audio->trouble()
	                        : m_video                     ? m_video->trouble()
	                                                      : QString();
	QString line;

	/* THE OTHER END'S SOUND TAKEN BY ITS PHONE, as it said (sec 2105): the
	 * silence explained, not taken for a fault of this end's. */
	if (m_audio->other_away())
		line += QLatin1Char(' ')
		        + (s.group.isEmpty() ? tr("%1's phone has taken the call's sound for now -- another call, as a rule: "
		                                  "they hear nothing, and say nothing.")
		                                       .arg(fzn_own_way(s.who))
		                             : tr("A phone in the call has taken its sound for now -- another call, as a "
		                                  "rule: they hear nothing, and say nothing."));
	if (!trouble.isEmpty())
		line += QLatin1Char(' ') + trouble;
	if (!m_moved.isEmpty() && id == m_up_id && now() - m_moved_at < FZN_CALL_BAR_MOVED_S)
		line += QLatin1Char(' ') + m_moved;
	/* WHY THIS SCREEN IS SHOWN NO MORE, or was not (sec 2182). */
	if (!m_unshown.isEmpty() && now() - m_unshown_at < FZN_CALL_BAR_UNSHOWN_S)
		line += QLatin1Char(' ') + m_unshown;
	return line;
}

/* THE LINE FOR THE CALL SHOWN, at the time now; one ringing here over a
 * call up says both, so the one up is not taken for gone (fuzzypickles'
 * media walk). */
void fzn_call_bar::say_shown()
{
	const QString what = carries(m_kinds);
	const QString under = m_up_id.isEmpty() || m_up_id == m_id ? QString() : QStringLiteral(". ") + up_words(m_up_id);
	QString words;

	/* A GROUP'S CALL as the group's, sec 1984: rung as one person's, each
	 * member heard somebody the bar did not name. */
	if (m_state == FZN_RPC_RINGING_IN && !m_group.isEmpty())
		words = tr("%1 is calling everyone in %2 (%3)").arg(fzn_own_way(m_who), fzn_own_way(m_group), what);
	/* AND WHO ELSE IT RINGS, sec 2054. */
	else if (m_state == FZN_RPC_RINGING_IN && !m_others.isEmpty())
		words = tr("%1 is calling %2 (%3)").arg(fzn_own_way(m_who), fzn_own_way(m_others), what);
	else if (m_state == FZN_RPC_RINGING_IN)
		words = tr("%1 is calling you (%2)").arg(said_of(m_who, m_id), what);
	/* A RING NOT YET GOT THERE SAID SO, sec 1997: "Calling bo..." until "no
	 * answer" read as though it rang where bo was away. */
	else if (m_state == FZN_RPC_RINGING_OUT && !m_group.isEmpty() && !m_reached)
		words = tr("Calling everyone in %1 (%2): nobody reached yet...").arg(fzn_own_way(m_group), what);
	else if (m_state == FZN_RPC_RINGING_OUT && !m_group.isEmpty())
		words = tr("Calling everyone in %1 (%2)...").arg(fzn_own_way(m_group), what);
	else if (m_state == FZN_RPC_RINGING_OUT && !m_reached)
		words = tr("Calling %1 (%2): not reached yet...").arg(said_of(m_who, m_id), what);
	else if (m_state == FZN_RPC_RINGING_OUT && !m_others.isEmpty())
		words = tr("Calling %1 (%2)...").arg(m_others, what);
	else if (m_state == FZN_RPC_RINGING_OUT)
		words = tr("Calling %1 (%2)...").arg(said_of(m_who, m_id), what);
	else
		words = up_words(m_id);
	/* A REFUSAL SAID FOR A FEW SECONDS, sec 2028, before the call it was of. */
	if (!m_refused.isEmpty() && now() - m_refused_at < FZN_CALL_BAR_ENDED_S)
		m_said->setText(m_refused + QLatin1Char(' ') + words + under);
	else {
		m_refused.clear();
		m_said->setText(words + under);
	}
	/* AND HEARD, without how long. */
	const bool up = m_state == FZN_RPC_UP && !m_hung.contains(m_id);

	if (up)
		words = m_group.isEmpty() ? tr("In a call with %1.").arg(said_of(m_who, m_id)) : tr("In a call in %1.").arg(fzn_own_way(m_group));
	tell({ m_refused, words, m_up_id.isEmpty() || m_hung.contains(m_up_id) ? QString() : up_news(m_up_id).trimmed() });
}

/* WHAT THE BAR SAYS, SAID TO A SCREEN READER, sec 2450: each of `news` as it comes, and not again while
 * it stands. Who called was told to nobody who cannot see it, and the line itself changes each second of
 * a call. */
void fzn_call_bar::tell(const QStringList &news)
{
	QStringList fresh;

	for (const QString &n : news)
		if (!n.isEmpty() && !m_told.contains(n))
			fresh << n;
	m_told = news;
	qtkit_announce(m_said, fresh.join(QLatin1Char(' ')));
}

void fzn_call_bar::tick()
{
	if (!m_up_id.isEmpty() && !m_id.isEmpty()) {
		/* EACH SECOND TOO: coming back from the phone's settings may
		 * bring no refresh (sec 2100). */
		if (m_audio->running())
			m_audio->look_again();
		/* AND THE PHONE'S OWN CALL, which brings no refresh. */
		if (screen_shown() && m_audio->away())
			refresh();
		/* A PEER'S FAULT, or its attack: said once a call. */
		if (m_video && m_video->refused() != m_undrawn) {
			if (m_undrawn_in != m_up_id)
				log(tr("A picture in the call with %1 was not drawn: it holds more than a picture, or none (%2 so far).")
				            .arg(fzn_own_way(m_seen.value(m_up_id).who))
				            .arg(m_video->refused()));
			m_undrawn = m_video->refused();
			m_undrawn_in = m_up_id;
		}
		/* WHO IS IN IT is asked too, in a call of several: nothing says that a line went bad. */
		if (of_several()) {
			ask_people();
			say_people_buttons();
		}
		say_shown();
		say_screen();
		show_theirs();
		show_pictures();
		show_people();
	} else if (!m_going_id.isEmpty()) {
		(void)refresh();
	}
}

/* THE PEOPLE OF THE CALL UP, sec 2350, as the node has them. */
void fzn_call_bar::ask_people()
{
	size_t n = 0;

	/* THOSE OF BEFORE STAND where the node misses an ask: with nobody in it the call was one of two,
	 * and the button that said Leave hung up, for everybody where this user had rung it. */
	if (m_people_of != m_up_id)
		m_people.clear();
	m_people_of = m_up_id;
	if (m_up_id.isEmpty()) {
		m_carrier = carried_by();
		m_moved.clear();
		return;
	}
	std::vector<fzn_rpc_call_person_t> got(FZN_CALL_PEOPLE_MAX);
	if (fzn_rpc_call_people(&m_rpc->c, m_up_id.toLatin1().constData(), got.data(), got.size(), &n) != FZN_RPC_OK)
		return;
	got.resize(n);
	m_people = std::move(got);
	ask_carrier();
	/* WHAT EVERYBODY HEARS OF THIS END goes through one path each, known here alone. */
	if (m_carrier.known ? m_carrier.mine : rang_it())
		for (const fzn_rpc_call_person_t &p : m_people)
			if (!p.mine && p.how == FZN_RPC_HOW_IN && p.lost != FZN_RPC_LOST_UNKNOWN && p.lost >= FZN_CALL_PEOPLE_BAD_PCT / 2)
				m_audio->set_lossy();
}

/* THROUGH WHOSE DEVICE IT GOES, sec 2390. Where the one it went through went off and another's took it
 * over, everybody heard nothing for some seconds: said once why, and that it is over. */
void fzn_call_bar::ask_carrier()
{
	fzn_rpc_call_carrier_t c;
	const uint32_t was = m_carrier.turn;

	m_carrier = carried_by();
	if (!of_several() || fzn_rpc_call_carrier(&m_rpc->c, m_up_id.toLatin1().constData(), &c) != FZN_RPC_OK)
		return;
	m_carrier.known = true;
	m_carrier.mine = c.mine;
	m_carrier.rings = c.rings;
	m_carrier.turn = c.turn;
	if (c.turn == was || c.moved != 1 || !c.has_before || c.seconds >= FZN_CALL_BAR_MOVED_S)
		return;
	const QByteArray before((const char *)c.before, 32);

	for (const fzn_rpc_call_person_t &p : m_people)
		if (p.mine && memcmp(p.user, c.before, 32) == 0)
			return;
	m_moved = tr("%1's device went off: the call goes on.").arg(fzn_own_way(name_of(before)));
	m_moved_at = now() - c.seconds;
	log(m_moved);
}

/* WHETHER SOMEBODY CAN BE BROUGHT IN from here: any contact by the device that carries the call, by
 * another those it rang before. A node that does not say who carries it: whoever rang it. */
bool fzn_call_bar::may_bring() const
{
	if (!m_carrier.known)
		return rang_it();
	if (m_carrier.rings != 1)
		return m_carrier.rings > 1;
	for (const fzn_rpc_call_person_t &p : m_people)
		if (!p.mine && p.how != FZN_RPC_HOW_IN && p.how != FZN_RPC_HOW_RINGING)
			return true;
	return false;
}

bool fzn_call_bar::of_several() const
{
	return !m_people.empty() && (m_people.size() > 2 || !m_seen.value(m_up_id).group.isEmpty());
}

/* WHETHER THIS USER RANG IT: theirs is then the number of who did. */
bool fzn_call_bar::rang_it() const
{
	for (const fzn_rpc_call_person_t &p : m_people)
		if (p.mine && p.from == 0)
			return true;
	return false;
}

/* WHETHER IT GOES ON WITHOUT THIS USER: two others in it, or one in it and one rung. */
bool fzn_call_bar::goes_on() const
{
	int in = 0, rung = 0;

	for (const fzn_rpc_call_person_t &p : m_people)
		if (!p.mine) {
			in += p.how == FZN_RPC_HOW_IN;
			rung += p.how == FZN_RPC_HOW_RINGING;
		}
	return in && in + rung > 1;
}

QString fzn_call_bar::name_of(const QByteArray &user)
{
	const auto it = m_names.constFind(user);
	const auto none = m_unnamed.constFind(user);
	char name[FZN_RPC_PEER_NAME_MAX + 1];

	if (it != m_names.constEnd())
		return *it;
	/* THAT SOMEBODY IS NO CONTACT holds for a while too: a name is every contact read, and the people
	 * are drawn four times a second. */
	if (none == m_unnamed.constEnd() || now() < *none || now() - *none >= FZN_CALL_BAR_UNNAMED_S) {
		if (fzn_rpc_user_name(&m_rpc->c, (const uint8_t *)user.constData(), name, sizeof name) && name[0]) {
			m_names.insert(user, QString::fromUtf8(name));
			m_unnamed.remove(user);
			return QString::fromUtf8(name);
		}
		m_unnamed.insert(user, now());
	}
	/* NO CONTACT: by what they call themselves, once that is known. */
	const QString called = m_faces->called(user);

	return called.isEmpty() ? tr("Someone") : called;
}

/* WHO IS IN IT, drawn: what the node says of each, and what is heard of them here. */
void fzn_call_bar::show_people()
{
	QVector<fzn_call_person> out;

	if (!of_several() || m_screen_on) {
		m_people_ticker->stop();
		if (!m_people_shown->isHidden()) {
			m_people_shown->show_people(out, 0);
			draw_face();
		}
		return;
	}
	const QVector<fzn_call_heard_t> heard = m_audio->heard();
	const QHash<uint16_t, QImage> pictures = m_video && !m_theirs_shown ? m_video->pictures() : QHash<uint16_t, QImage>();
	fzn_call_person me;

	for (const fzn_rpc_call_person_t &p : m_people) {
		fzn_call_person q;

		q.from = p.from;
		q.how = p.how;
		q.lost = p.lost;
		q.mine = p.mine;
		q.key = QByteArray((const char *)p.user, 32);
		if (p.mine) {
			q.name = tr("You");
			q.speaking = m_audio->speaking();
			q.muted = m_mute->isChecked();
			q.picture = m_theirs_shown ? QImage() : m_own;
			me = q;
			continue;
		}
		q.name = name_of(q.key);
		if (q.in())
			for (const fzn_call_heard_t &h : heard)
				if (h.from == p.from) {
					q.speaking = h.speaking;
					q.muted = h.muted;
					q.away = h.away;
				}
		const qint64 age = m_video ? m_video->picture_age_ms(p.from) : -1;
		if (q.in() && age >= 0 && age <= FZN_CALL_BAR_STILL_MS)
			q.picture = pictures.value(p.from);
		out << q;
	}
	/* THEIR OWN LAST, where a picture of oneself stands everywhere. */
	if (me.mine)
		out << me;
	/* LESS THAN HALF THE WINDOW, which the page under the bar keeps; beside a screen shown, which
	 * has half of it, a row. */
	const int tall = window()->height();
	m_people_shown->show_people(out, m_theirs_shown ? 3 * fontMetrics().height() : tall * 2 / 5);
	m_people_ticker->start();
	draw_face();
}

/* WHAT A CALL OF SEVERAL OFFERS, and one under way without this user. */
void fzn_call_bar::say_people_buttons()
{
	const bool up = !m_up_id.isEmpty() && !m_hung.contains(m_up_id);
	const bool rang = up && rang_it() && (!m_carrier.known || m_carrier.mine), offered = m_id.isEmpty() && !m_going_id.isEmpty();

	m_hang_up->setText(up && goes_on() ? tr("Leave") : tr("Hang up"));
	m_bring->setVisible(up && may_bring());
	m_end->setVisible((rang && goes_on()) || (offered && m_going_mine));
	m_join->setVisible(offered);
	m_later->setVisible(offered && !m_going_here);
	if (m_end->isHidden()) {
		m_end_again.armed.clear();
		m_end->setText(tr("End for everyone"));
	}
}

/* A CALL UNDER WAY WITHOUT THIS USER, looked for while there is no other: the one this device
 * carries first, as it ends with it. */
void fzn_call_bar::look_going()
{
	fzn_rpc_call_standing_t on[FZN_RPC_CALLS_MAX];
	const fzn_rpc_call_standing_t *chosen = nullptr;
	const QString was = m_going_id;
	size_t n = 0;

	m_going_id.clear();
	m_going_words.clear();
	m_going_here = m_going_mine = false;
	if (!m_id.isEmpty() || fzn_rpc_call_standing(&m_rpc->c, on, FZN_RPC_CALLS_MAX, &n) != FZN_RPC_OK)
		return;
	for (size_t i = 0; i < n; i++)
		if (on[i].here ? !chosen || !chosen->here : !chosen && !m_not_now.contains(QString::fromLatin1(on[i].id)))
			chosen = &on[i];
	if (!chosen)
		return;
	char name[FZN_RPC_PEER_NAME_MAX + 1];
	const QString going = fzn_call_going_words(*chosen);
	QString where;

	m_going_id = QString::fromLatin1(chosen->id);
	m_going_here = chosen->here;
	/* ANOTHER'S CALL, carried on by this device, is not this user's to end. */
	uint8_t host[32], user[32];

	m_going_mine = chosen->here
	               && (!chosen->has_user
	                   || (fzn_rpc_identity(&m_rpc->c, host, user) == FZN_RPC_OK && memcmp(user, chosen->user, 32) == 0));
	if (chosen->has_group && fzn_rpc_group_name_of(&m_rpc->c, chosen->group, name, sizeof name))
		where = QString::fromUtf8(name);
	if (!where.isEmpty())
		m_going_words = m_going_here ? tr("The call in %1 goes on through this device: %2.").arg(where, going)
		                             : tr("A call in %1 is under way: %2.").arg(where, going);
	else {
		const QString who = chosen->has_user ? name_of(QByteArray((const char *)chosen->user, 32)) : tr("someone");

		m_going_words = m_going_here ? tr("The call with %1 goes on through this device: %2.").arg(fzn_own_way(who), going)
		                             : tr("The call from %1 is under way: %2.").arg(fzn_own_way(who), going);
	}
	if (m_going_id != was)
		log(tr("A call goes on without this user, and is offered: %1").arg(m_going_words));
}

bool fzn_call_bar::join()
{
	const QByteArray id = m_going_id.toLatin1();
	QStringList ended;

	if (id.isEmpty())
		return false;
	if (!fzn_call_join(&m_rpc->c, id.constData(), &ended)) {
		const QString why = why_not();

		log(tr("The call under way could not be joined: %1").arg(why));
		m_refused = tr("Could not join the call: %1.").arg(why);
		m_refused_at = now();
		(void)refresh();
		return false;
	}
	log(tr("The call under way was joined; %n other(s) let go for it.", nullptr, (int)ended.size()));
	m_ended.clear();
	(void)refresh();
	return true;
}

void fzn_call_bar::not_now()
{
	if (!m_going_id.isEmpty())
		m_not_now.insert(m_going_id, true);
	m_ended.clear();
	(void)refresh();
}

bool fzn_call_bar::end_for_all()
{
	const QString id = !m_up_id.isEmpty() ? m_up_id : m_going_here ? m_going_id : QString();

	if (id.isEmpty())
		return false;
	if (!respond_to(id, "hangup")) {
		const QString why = why_not();

		m_refused = tr("Could not end the call: %1.").arg(why);
		m_refused_at = now();
		(void)refresh();
		return false;
	}
	log(tr("The call was ended for everybody in it."));
	(void)refresh();
	return true;
}

bool fzn_call_bar::bring_in(const QByteArray &user)
{
	if (m_up_id.isEmpty() || user.size() != 32)
		return false;
	const QString who = name_of(user);

	if (fzn_rpc_call_ring_one(&m_rpc->c, m_up_id.toLatin1().constData(), (const uint8_t *)user.constData()) != FZN_RPC_OK) {
		const QString why = why_not();

		log(tr("%1 was not rung into the call: %2").arg(who, why));
		m_refused = tr("Could not ring %1: %2.").arg(fzn_own_way(who), why);
		m_refused_at = now();
		say_shown();
		return false;
	}
	log(tr("%1 is rung into the call.").arg(who));
	(void)refresh();
	return true;
}

/* WHOM TO BRING IN: those rung who are not in it, and the contacts. */
void fzn_call_bar::ask_bring_in()
{
	const QString call = m_up_id;
	QMenu menu;
	QHash<QByteArray, bool> there;
	QPointer<fzn_call_bar> here(this);
	const auto add = [&](const QByteArray &key, const QString &words) {
		const QFontMetrics fm(menu.font());

		menu.addAction(fm.elidedText(words, Qt::ElideRight, 40 * fm.averageCharWidth()).replace(QLatin1Char('&'), QLatin1String("&&")))
		        ->setData(key);
	};

	for (const fzn_rpc_call_person_t &p : m_people) {
		const QByteArray key((const char *)p.user, 32);

		there.insert(key, true);
		if (p.mine || p.how == FZN_RPC_HOW_IN || p.how == FZN_RPC_HOW_RINGING)
			continue;
		if (menu.isEmpty())
			menu.addAction(tr("Ring again:"))->setEnabled(false);
		add(key, name_of(key));
	}
	fzn_rpc_peer_list_resp_t peers;
	std::vector<std::pair<QString, QByteArray>> others;

	memset(&peers, 0, sizeof peers);
	/* A CONTACT NOT RUNG INTO IT YET is rung by the device that carries the call alone. */
	if ((!m_carrier.known || m_carrier.rings > 1) && fzn_rpc_peer_list(&m_rpc->c, &peers) == FZN_RPC_OK)
		for (size_t i = 0; i < peers.count; i++) {
			const QByteArray key((const char *)peers.entries[i].root_pubkey, 32);

			if (peers.entries[i].state == FZN_RPC_CONTACT_ACTIVE && fzn_gui_is_key(key) && !there.contains(key))
				others.emplace_back(QString::fromUtf8(peers.entries[i].name, (int)peers.entries[i].name_len), key);
		}
	free(peers.entries);
	std::sort(others.begin(), others.end(),
	          [](const auto &a, const auto &b) { return a.first.compare(b.first, Qt::CaseInsensitive) < 0; });
	if (!others.empty())
		menu.addAction(tr("Bring in a contact:"))->setEnabled(false);
	for (const auto &o : others)
		add(o.second, o.first);
	if (menu.isEmpty())
		menu.addAction(tr("Every contact is in the call, or rung."))->setEnabled(false);
	const QAction *chosen = fzn_menu_exec(&menu, m_bring, m_bring->mapToGlobal(QPoint(0, m_bring->height())));

	if (!here || !chosen || !chosen->data().isValid())
		return;
	if (m_up_id != call) {
		log(tr("The call somebody was to be brought into is over: nobody is rung."));
		return;
	}
	(void)bring_in(chosen->data().toByteArray());
}

bool fzn_call_bar::picture_shown() const { return !m_picture->isHidden() && !m_remote.isNull(); }

bool fzn_call_bar::own_picture_shown() const { return !m_picture->isHidden() && !m_own.isNull(); }

/* THE PICTURES: the other end's while fresh, on any call up -- a call rung
 * as sound may still carry one -- and this end's in the bottom right,
 * a quarter of the width, while the camera sends. */
void fzn_call_bar::show_pictures()
{
	const qint64 age = m_video ? m_video->picture_age_ms() : -1;

	/* NO CALL UP, NO PICTURE: the channel stopped has no age, so the
	 * other end's is blanked below, and the camera stopped this end's. */
	if (!m_video)
		return;
	if (!m_remote.isNull() && (age < 0 || age > FZN_CALL_BAR_STILL_MS))
		m_remote = QImage();
	if (m_video && !m_video->camera_on())
		m_own = QImage();
	/* IN A CALL OF SEVERAL each one's stands with their name (sec 2350). */
	if ((m_remote.isNull() && m_own.isNull()) || m_theirs_shown || of_several()) {
		m_picture->clear();
		m_picture->hide();
		draw_face();
		return;
	}
	QImage canvas(320, 240, QImage::Format_RGB32);
	canvas.fill(Qt::black);
	QPainter p(&canvas);
	p.setRenderHint(QPainter::SmoothPixmapTransform);
	if (!m_remote.isNull()) {
		const QSize at = m_remote.size().scaled(canvas.size(), Qt::KeepAspectRatio);
		p.drawImage(QRect((canvas.width() - at.width()) / 2, (canvas.height() - at.height()) / 2, at.width(),
		                  at.height()),
		            m_remote);
	} else {
		p.setPen(Qt::white);
		p.drawText(canvas.rect(), Qt::AlignCenter, tr("No picture from them"));
	}
	if (!m_own.isNull()) {
		const QSize at = m_own.size().scaled(canvas.width() / 4, canvas.width() / 4, Qt::KeepAspectRatio);
		const QRect r(canvas.width() - at.width() - 6, canvas.height() - at.height() - 6, at.width(),
		              at.height());
		p.drawImage(r, m_own);
		p.setPen(Qt::white);
		p.drawRect(r.adjusted(0, 0, -1, -1));
	}
	p.end();
	m_picture->setPixmap(QPixmap::fromImage(canvas));
	m_picture->show();
	draw_face();
}

void fzn_call_bar::log(const QString &line)
{
	if (m_log_told)
		m_log_told(fzn_not_apart(line));
}

bool fzn_call_bar::ring(const QString &who, unsigned kinds)
{
	/* ONE CONTACT OR GROUP, a comma in its name escaped (sec 2037). */
	const QByteArray w = fzn_gui_one_callee(who.toUtf8());
	char id[FZN_RPC_ID_HEX + 1];

	if (who.isEmpty()
	    || fzn_rpc_ring(&m_rpc->c, w.constData(), (size_t)w.size(), (uint8_t)kinds, id) != FZN_RPC_OK) {
		log(tr("%1 was not called: %2").arg(who, QString::fromUtf8(m_rpc->c.error[0] ? m_rpc->c.error : "no answer")));
		return false;
	}
	m_rung.insert(QString::fromLatin1(id), who);
	log(tr("Calling %1").arg(who));
	refresh();
	return true;
}

void fzn_call_bar::set_screen(bool allowed)
{
	m_screen_allowed = allowed;
	as_screen(allowed && m_state == FZN_RPC_RINGING_IN);
}

/* THE BAR AS A SCREEN: stacked, the caller in a large face, Answer and
 * Decline tall enough to be found without looking for them. */
void fzn_call_bar::as_screen(bool on)
{
	if (on == m_screen_on)
		return;
	m_screen_on = on;
	m_row->setDirection(on ? QBoxLayout::TopToBottom : QBoxLayout::LeftToRight);
	const QFont big = on ? scaled(font(), 1.8) : font();
	m_said->setFont(big);
	m_named_row->setDirection(on ? QBoxLayout::TopToBottom : QBoxLayout::LeftToRight);
	draw_face();
	for (QPushButton *b : { m_answer, m_decline }) {
		b->setFont(big);
		b->setMinimumHeight(on ? 4 * QFontMetrics(big).height() : 0);
	}
	/* RED AND GREEN on the screen, whatever the scheme, as every phone's
	 * are: the colours are the buttons' meaning before their words. Each
	 * dark enough that its white words read at 4.5 to 1: #1e8e3e was 4.2
	 * (fuzzypickles' a11y walk). */
	m_decline->setStyleSheet(on ? fzn_solid_button(QStringLiteral("#d93025")) : QString());
	m_answer->setStyleSheet(on ? fzn_solid_button(QStringLiteral("#188038")) : QString());
}

/* WHY THE NODE DID NOT DO IT, in words for the bar. */
QString fzn_call_bar::why_not() const
{
	return fzn_gui_rpc_unanswered(m_rpc) || !m_rpc->c.error[0] ? tr("the node did not answer") : QString::fromUtf8(m_rpc->c.error);
}

/* THIS END'S MICROPHONE AND CAMERA OFF, whatever the node answered (sec 2028). */
void fzn_call_bar::stop_media()
{
	carry(QString(), false);
	if (m_camera->isChecked())
		set_camera(false);
}

bool fzn_call_bar::respond_to(const QString &call, const char *what)
{
	const QByteArray id = call.toLatin1();

	if (call.isEmpty() || fzn_rpc_respond(&m_rpc->c, id.constData(), what) != FZN_RPC_OK) {
		log(tr("The call could not be told to %1: %2")
		            .arg(QString::fromLatin1(what), QString::fromUtf8(m_rpc->c.error[0] ? m_rpc->c.error : "no answer")));
		return false;
	}
	return true;
}

/* THE KEYBOARD KEPT: Answer or Decline pressed hides itself, and the focus
 * went to the next widget in the window -- a host's "Back Up...", which
 * the next Return asked for (fuzzypickles' media walk). Mute takes it, a
 * Return there harmless; else Hang up. */
bool fzn_call_bar::respond(const char *what, int state)
{
	const bool held = m_answer->hasFocus() || m_decline->hasFocus();
	QStringList ending;

	/* THE CALL UP GIVES WAY to the one answered, and the screen shown in it
	 * goes first (sec 2182), whatever the node then answers. */
	if (state == FZN_RPC_RINGING_IN && !strcmp(what, "answer") && m_state == state)
		stop_screen();
	/* EVERY OTHER CALL UP OR RINGING OUT, as the node last listed them:
	 * one up left standing beside the one answered was the one refresh
	 * showed again, equal in rank, and the friend answered heard nobody
	 * (fuzzypickles, who ended them in their window). Every way in -- the
	 * button, a key, a notification -- comes through answer(), so here. */
	if (state == FZN_RPC_RINGING_IN && !strcmp(what, "answer"))
		for (auto it = m_seen.constBegin(); it != m_seen.constEnd(); ++it)
			if (it.key() != m_id && (it->state == FZN_RPC_UP || it->state == FZN_RPC_RINGING_OUT))
				ending << it.key();
	if (m_id.isEmpty() || m_state != state)
		return false;
	if (!respond_to(m_id, what)) {
		/* REFUSED, OR NOT ANSWERED, SAID, sec 2028: the press did nothing the
		 * bar showed, and a ring hung up keeps nothing of this end's on. */
		const QString why = why_not();

		if (!strcmp(what, "hangup"))
			stop_media();
		m_refused = !strcmp(what, "answer")    ? tr("Could not answer the call: %1.").arg(why)
		            : !strcmp(what, "decline") ? tr("Could not decline the call: %1.").arg(why)
		                                       : tr("Could not end the call: %1.").arg(why);
		m_refused_at = now();
		say_shown();
		return false;
	}
	/* ANSWERED OVER A CALL UP, the one up ended, as a phone's "end and
	 * answer": both stood up, the bar saying only the new one. */
	for (const QString &other : ending)
		if (let_go(other))
			log(tr("The call with %1 ended to answer %2.").arg(m_seen.value(other).who, m_who));
	/* TURNED DOWN HERE: not offered again, though it goes on without them. */
	if (!strcmp(what, "decline"))
		m_not_now.insert(m_id, true);
	refresh();
	if (held && !m_mute->isHidden())
		m_mute->setFocus(Qt::OtherFocusReason);
	else if (held && !m_hang_up->isHidden())
		m_hang_up->setFocus(Qt::OtherFocusReason);
	return true;
}

/* THE CALL `id` LET GO: left where it goes on without this user, sec 2350, and else ended. */
bool fzn_call_bar::let_go(const QString &id)
{
	if (id != m_up_id || !goes_on())
		return respond_to(id, "hangup");
	if (fzn_rpc_call_leave(&m_rpc->c, id.toLatin1().constData()) != FZN_RPC_OK) {
		log(tr("The call could not be left: %1").arg(why_not()));
		return false;
	}
	m_left.insert(id, true);
	m_not_now.insert(id, true);
	return true;
}

bool fzn_call_bar::answer() { return respond("answer", FZN_RPC_RINGING_IN); }

bool fzn_call_bar::decline() { return respond("decline", FZN_RPC_RINGING_IN); }

/* HANG UP ENDS THE CALL UP, where one is, under one ringing here too. */
bool fzn_call_bar::hang_up()
{
	if (!m_up_id.isEmpty()) {
		/* OFF HERE WHATEVER THE NODE ANSWERS, sec 2028: refused or not answered
		 * for, the microphone and camera went on with the call still up. */
		if (!let_go(m_up_id)) {
			m_hung.insert(m_up_id, why_not());
			stop_media();
			if (!m_id.isEmpty())
				say_shown();
			return false;
		}
		refresh();
		return true;
	}
	return respond("hangup", FZN_RPC_RINGING_OUT);
}

/* THE BUTTONS SAY WHAT THEY WILL DO NEXT (sec 1491): Unmute, Stop camera. */
void fzn_call_bar::set_muted(bool muted)
{
	m_audio->set_muted(muted);
	m_mute_call = muted ? m_up_id : QString();
	m_mute->blockSignals(true);
	m_mute->setChecked(muted);
	m_mute->blockSignals(false);
	m_mute->setText(muted ? tr("Unmute") : tr("Mute"));
}

void fzn_call_bar::set_speaker(bool loud)
{
	m_audio->set_speaker(loud);
	m_speaker->blockSignals(true);
	m_speaker->setChecked(loud);
	m_speaker->blockSignals(false);
	m_speaker->setText(loud ? tr("Speaker off") : tr("Speaker"));
}

bool fzn_call_bar::screen_shown() const { return m_video && m_video->screen_shown(); }

QString fzn_call_bar::screen_said() const { return screen_shown() ? m_shown->text() : QString(); }

fzn_screen_view *fzn_call_bar::their_screen() const { return m_theirs_shown ? m_theirs : nullptr; }

/* ASKED EACH TIME, and answered only for the call it was asked in: one that
 * ended, or gave way, while the menu stood is shown nothing. */
void fzn_call_bar::ask_screen()
{
	const QString call = m_up_id;
	const std::vector<fzn_screen_feed::choice> choices = fzn_screen_feed::choices();
	const seen s = m_seen.value(call);
	QMenu menu;
	QPointer<fzn_call_bar> here(this);

	if (call.isEmpty() || !m_video)
		return;
	QAction *title = menu.addAction(s.group.isEmpty() ? tr("What %1 is to see:").arg(fzn_own_way(s.others.isEmpty() ? s.who : s.others))
	                                                  : tr("What everyone in %1 is to see:").arg(fzn_own_way(s.group)));
	title->setEnabled(false);
	bool told = !fzn_screen_feed::holes();
	for (size_t i = 0; i < choices.size(); i++) {
		/* A HOLE IN THE PICTURE, which the one who shows it cannot see. */
		if (choices[i].window && !told) {
			menu.addAction(tr("Keep a window you show in front: what lies over it may be blank for them."))->setEnabled(false);
			told = true;
		}
		/* NO TITLE AS WIDE AS THE SCREEN, and an ampersand in one is itself. */
		QAction *a = menu.addAction(QFontMetrics(menu.font())
		                                    .elidedText(choices[i].words, Qt::ElideRight, 60 * QFontMetrics(menu.font()).averageCharWidth())
		                                    .replace(QLatin1Char('&'), QLatin1String("&&")));
		a->setData((int)i);
	}
	const QAction *chosen = fzn_menu_exec(&menu, m_screen, m_screen->mapToGlobal(QPoint(0, m_screen->height())));

	if (!here || !chosen || !chosen->data().isValid())
		return;
	const int i = chosen->data().toInt();

	if (m_up_id != call || i < 0 || (size_t)i >= choices.size()) {
		log(tr("The call the screen was chosen for is over: nothing is shown."));
		return;
	}
	(void)show_screen(choices[(size_t)i]);
}

bool fzn_call_bar::show_screen(const fzn_screen_feed::choice &what)
{
	if (!m_video || m_up_id.isEmpty() || m_hung.contains(m_up_id))
		return false;
	/* ONE AT A TIME, with one strip: the one shown before is ended. */
	if (screen_shown())
		stop_screen();
	m_unshown.clear();
	const bool camera = m_camera->isChecked();
	if (camera)
		set_camera(false);
	m_screen_what = what.words;
	m_screen_call = m_up_id;
	m_screen_at = now();
	if (!m_video->show_screen(what)) {
		m_unshown = m_video->screen_trouble();
		m_unshown_at = now();
		log(tr("The screen is not shown: %1").arg(m_unshown));
		say_screen();
		if (camera)
			set_camera(true);
		say_shown();
		return false;
	}
	m_screen_waits = fzn_screen_feed::asks();
	m_screen_camera = m_screen_waits && camera;
	if (m_screen_waits)
		log(tr("This device asks whether the screen may be shown to %1: %2").arg(m_seen.value(m_up_id).who, what.words));
	else
		log(tr("The screen is shown to %1: %2").arg(m_seen.value(m_up_id).who, what.words));
#ifndef Q_OS_ANDROID
	/* ABOVE EVERY OTHER WINDOW, at the top of the screen that is shown: the
	 * bar is behind what the person now does there. Android says it itself,
	 * in its status bar, and has no such window for a program.
	 *
	 * ON X11 NO WINDOW MANAGER HAS IT: whatever one makes of a hint, the
	 * screen is shown on. Trinity's hides a program's tools as soon as
	 * another program is used, and any leaves a window behind on the virtual
	 * desktop it was made on. It is kept in front by `place_strip`, and takes
	 * no keyboard: the bar's own button is what a keyboard stops it by. */
	const bool x11 = QGuiApplication::platformName() == QLatin1String("xcb");
	auto *strip = new told_window((x11 ? Qt::Window | Qt::X11BypassWindowManagerHint : Qt::Tool) | Qt::FramelessWindowHint
	                              | Qt::WindowStaysOnTopHint | Qt::WindowDoesNotAcceptFocus);
	strip->setObjectName(QStringLiteral("call_bar_strip"));
	strip->setAttribute(Qt::WA_ShowWithoutActivating);
	strip->setAttribute(Qt::WA_MacAlwaysShowToolWindow);
	strip->setWindowTitle(tr("Your screen is shown"));
	/* CLOSED IS STOPPED: never shown on with nothing saying so. */
	strip->closed = [this]() { stop_screen(); };
	auto *row = new QHBoxLayout(strip);
	fzn_no_margins(row);
	m_strip_said = fzn_plain_label(strip);
	m_strip_said->setStyleSheet(QStringLiteral("QLabel { " SHOWN_STYLE " }"));
	auto *stop = new QPushButton(tr("Stop showing"), strip);
	stop->setObjectName(QStringLiteral("call_bar_strip_stop"));
	connect(stop, &QPushButton::clicked, [this]() { stop_screen(); });
	row->addWidget(m_strip_said, 1);
	row->addWidget(stop);
	m_strip = strip;
	m_strip_name = what.window ? QString() : what.name;
	m_strip_on = QRect();
	m_strip_manager = 0;
	say_screen();
	strip->show();
#else
	say_screen();
#endif
	m_screen->hide();
	say_shown();
	return true;
}

void fzn_call_bar::stop_screen()
{
	const bool was = screen_shown();

	if (m_video)
		m_video->stop_screen();
	if (was)
		log(m_screen_waits ? tr("The screen was not shown.") : tr("The screen is shown no more."));
	screen_refused();
	say_screen();
}

/* NOTHING WAS SHOWN, the system's question answered with no or let go: the camera is as it was
 * before Screen... was pressed. One the screen was shown in place of stays off (sec 2182). */
void fzn_call_bar::screen_refused()
{
	const bool camera = m_screen_waits && m_screen_camera && m_screen_call == m_up_id && !m_up_id.isEmpty()
	                    && !m_hung.contains(m_up_id);

	m_screen_waits = m_screen_camera = false;
	if (camera && m_video && !m_video->screen_shown() && m_video->running()) {
		log(tr("The camera is on again, as nothing was shown in its place."));
		set_camera(true);
	}
}

/* ENDED WITH NOBODY HERE STOPPING IT: said why. */
void fzn_call_bar::screen_ended()
{
	m_unshown = m_video->screen_trouble();
	m_unshown_at = now();
	log((m_screen_waits ? tr("The screen is not shown: %1") : tr("The screen is shown no more: %1"))
	            .arg(m_unshown.isEmpty() ? tr("the call's picture stopped") : m_unshown));
	screen_refused();
	say_screen();
	if (!m_id.isEmpty())
		say_shown();
}

/* THE STRIP'S WORDS AND ITS PLACE: one line cut to what the screen has beside
 * the button, whatever a page called itself; at the top of the screen shown, or
 * for a window -- whose place Qt does not say -- of the one the bar is on. Put
 * back where that changed, or where some of it is on no screen; and in front
 * each second, of a window that came over it as unmanaged as it is. */
void fzn_call_bar::place_strip(const QString &line)
{
	const QScreen *on = QWidget::screen();

	for (const QScreen *s : QGuiApplication::screens())
		if (!m_strip_name.isEmpty() && s->name() == m_strip_name)
			on = s;
	const QRect place = on->geometry();
	/* ANOTHER WINDOW MANAGER, sec 2196: xfwm4 started again draws no window
	 * that was there before it and that no manager has -- on top, raised each
	 * second, and not to be seen. Only a new one is. */
	const unsigned manager = fzn_screen_feed::manager();
	if (manager != m_strip_manager) {
		if (manager && m_strip_manager && m_strip->isVisible()) {
			log(tr("The desktop's window manager was started again: the line that says the screen is shown was made anew."));
			static_cast<told_window *>(m_strip)->anew();
		}
		/* NONE FOR A WHILE: whichever comes is another. */
		m_strip_manager = manager ? manager : m_strip_manager ? 1u : 0u;
	}
	const auto *stop = m_strip->findChild<QPushButton *>();
	/* THE LABEL'S OWN edges and the row's gap, as well as the button. */
	const int beside = stop->sizeHint().width() + m_strip->layout()->spacing() + 12;
	const QString words = m_strip_said->fontMetrics().elidedText(line, Qt::ElideRight, qMax(0, place.width() - beside));

	if (words == m_strip_said->text() && place == m_strip_on && place.contains(m_strip->geometry())) {
		if (m_strip->windowFlags() & Qt::X11BypassWindowManagerHint)
			m_strip->raise();
		return;
	}
	m_strip_said->setText(words);
	m_strip_said->setToolTip(line);
	m_strip_on = place;
	m_strip->layout()->activate();
	const QSize size = m_strip->sizeHint().boundedTo(QSize(place.width(), place.height()));
	m_strip->setGeometry(place.x() + (place.width() - size.width()) / 2, place.y(), size.width(), size.height());
	m_strip->raise();
}

/* THE SAME IN THE BAR, over a few lines, its title no longer than the menu had
 * it and than the bar can break: a page's address has no space to break at. */
void fzn_call_bar::say_shown_row()
{
	const seen s = m_seen.value(m_screen_call);
	const QString whom = !s.group.isEmpty()    ? tr("everyone in %1").arg(fzn_own_way(s.group))
	                     : !s.others.isEmpty() ? s.others
	                                           : s.who;
	/* THE SYSTEM'S QUESTION STANDS, and nothing is seen until it has its yes. */
	if (m_screen_waits && !m_video->screen()->own().isNull()) {
		m_screen_waits = m_screen_camera = false;
		m_screen_at = now();
		log(tr("The screen is shown to %1: %2").arg(s.who, m_screen_what));
	}
	if (m_screen_waits) {
		const QString line = tr("Nothing is shown to %1 yet: this device asks you first.").arg(whom);

		m_shown->setText(line);
		if (m_strip)
			place_strip(line);
		return;
	}
	const QFontMetrics fm = m_shown->fontMetrics();
	const int room = qMin(60 * fm.averageCharWidth(),
	                      width() - m_unshow->sizeHint().width() - m_shown_row->layout()->spacing() - 40);
	const QString line = tr("Your screen is shown to %1: %2")
	                             .arg(whom, fm.elidedText(m_screen_what, Qt::ElideRight, qMax(room, 12 * fm.averageCharWidth())));

	m_shown->setText(m_video->screen()->seen() || now() - m_screen_at < FZN_CALL_BAR_UNSEEN_S
	                         ? line
	                         : line + QLatin1Char('\n')
	                                   + tr("Nothing there has said that it shows it. An older program shows it small."));
	if (m_strip)
		place_strip(tr("Your screen is shown to %1: %2").arg(whom, fzn_own_way(m_screen_what)));
}

/* WHETHER THIS SCREEN IS SHOWN, wherever it is said: the line, the strip and
 * the button follow what is, not what was pressed. */
void fzn_call_bar::say_screen()
{
	if (!screen_shown()) {
		const bool was = !m_shown_row->isHidden();

		m_shown_row->hide();
		m_shown->clear();
		if (m_strip) {
			/* LATER: its own button may be what stopped it. */
			m_strip->hide();
			m_strip->deleteLater();
			m_strip = nullptr;
			m_strip_said = nullptr;
		}
		m_screen_call.clear();
		if (was) {
			m_screen->setVisible(!m_up_id.isEmpty() && m_video && m_video->running() && fzn_screen_feed::offered());
			show_pictures();
		}
		return;
	}
	say_shown_row();
	m_shown_row->show();
}

/* THE OTHER END'S SCREEN, in the bar where its picture was, or in the window it
 * was put in; gone with it. */
void fzn_call_bar::show_theirs()
{
	const bool is = m_video && !m_video->their_screen().isNull();

	if (is != m_theirs_shown) {
		m_theirs_shown = is;
		if (is)
			log(tr("%1 shows their screen.").arg(m_seen.value(m_up_id).who));
		else
			set_apart(false);
		/* ROOM TO READ IN: half the window's height, where it has it. */
		m_theirs->setMinimumHeight(is ? qMax(m_theirs->minimumSizeHint().height(), window()->height() / 2) : 0);
		m_theirs->setVisible(is);
		show_pictures();
	}
#ifndef Q_OS_ANDROID
	m_apart->setVisible(is && (!m_phone || m_window));
#endif
	if (is)
		m_theirs->changed();
}

void fzn_call_bar::set_apart(bool apart)
{
	if (apart == (m_window != nullptr) || (apart && !m_theirs_shown))
		return;
	if (apart) {
		auto *w = new told_window(Qt::Window);

		w->setObjectName(QStringLiteral("call_bar_window"));
		w->setWindowTitle(tr("The screen of %1").arg(fzn_own_way(m_seen.value(m_up_id).who)));
		w->closed = [this]() { set_apart(false); };
		auto *col = new QVBoxLayout(w);
		m_col->removeWidget(m_theirs);
		col->addWidget(m_theirs);
		m_window = w;
		/* AS LARGE AS WHAT IT SHOWS, where the desktop has the room. */
		const QSize room = QWidget::screen()->availableSize();
		w->resize(QSize(m_theirs->screen_size() + QSize(40, 80)).boundedTo(QSize(room.width() * 9 / 10, room.height() * 9 / 10)));
		m_theirs->show();
		w->show();
	} else {
		m_theirs->setParent(this);
		m_col->insertWidget(m_col->indexOf(m_shown_row) + 1, m_theirs, 1);
		m_theirs->setVisible(m_theirs_shown);
		m_window->hide();
		m_window->deleteLater();
		m_window = nullptr;
	}
	m_theirs->show_whole();
	m_apart->setText(m_window ? tr("Back here") : tr("Larger"));
}

void fzn_call_bar::set_camera(bool on)
{
	if (m_video)
		m_video->set_camera(on);
	m_camera->blockSignals(true);
	m_camera->setChecked(on);
	m_camera->blockSignals(false);
	m_camera->setText(on ? tr("Stop camera") : tr("Camera"));
	m_camera_call = on ? m_up_id : QString();
	/* THE SCREEN GAVE WAY to it (sec 2182). */
	say_screen();
	show_pictures();
}

QString fzn_call_bar::said() const { return m_said->text(); }

QStringList fzn_call_bar::buttons() const
{
	QStringList out;
	for (const QPushButton *b : { m_decline, m_answer, m_mute, m_speaker, m_camera, m_screen, m_unshow, m_apart, m_bring, m_end, m_hang_up,
	                              m_later, m_join })
		if (!b->isHidden() && (b != m_unshow || !m_shown_row->isHidden()))
			out << b->text();
	return out;
}
