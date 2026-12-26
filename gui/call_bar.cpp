/* One line for the call that matters: call_bar.h, fuzznet sec 1238. */
#include "call_bar.h"
#include "plain_label.h"
#include "call_audio.h"
#include "clock_words.h"
#include "call_video.h"
#include "rpc_ask.h"
#include "phone_layout.h"

#include <QByteArray>
#include <QBoxLayout>
#include <QFontMetrics>
#include <QLabel>
#include <QPainter>
#include <QPixmap>
#include <QPushButton>
#include <QResizeEvent>
#include <QTimer>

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

fzn_call_bar::fzn_call_bar(fzn_notebook_view_ask_t ask, void *ask_ctx, const QString &node_socket, QWidget *parent)
    : QWidget(parent), m_rpc(new fzn_gui_rpc), m_audio(new fzn_call_audio(ask, ask_ctx)),
      m_video(node_socket.isEmpty() ? nullptr : new fzn_call_video(node_socket, this))
{
	fzn_gui_rpc_init(m_rpc, ask, ask_ctx);
	/* NAMED, so a host or a test finds each widget (sec 1491). */
	setObjectName(QStringLiteral("call_bar"));
	m_said = fzn_plain_label(this);
	m_said->setObjectName(QStringLiteral("call_bar_text"));
	m_said->setWordWrap(true);
	m_said->setAccessibleName(tr("The call"));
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
	m_col->addWidget(m_picture);
	m_row = new QBoxLayout(QBoxLayout::LeftToRight);
	m_col->addLayout(m_row);
	m_row->addWidget(m_said, 1);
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
	for (QPushButton *b : { m_mute, m_speaker, m_camera, m_hang_up })
		m_row->addWidget(b);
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
	}
	/* EACH SECOND WHILE UP, the time said again, nothing asked. */
	m_ticker = new QTimer(this);
	m_ticker->setInterval(1000);
	QObject::connect(m_ticker, &QTimer::timeout, [this]() { tick(); });
	/* NOTHING OFFERED until a call is read (sec 1513): a node that cannot
	 * list calls left every button showing over an empty window. */
	for (QPushButton *b : { m_answer, m_decline, m_mute, m_speaker, m_camera, m_hang_up })
		b->hide();
	fzn_phone_layout_watch(this);
	refresh();
}

fzn_call_bar::~fzn_call_bar()
{
	/* THE VIDEO IS NO QObject, so `this` as its owner frees nothing: let
	 * go here, its channel closed and its camera with it, before the
	 * widget's children go. Unfreed, a bar closed mid-call held the
	 * node's media channel open (found by sancheck, sec 1712). */
	delete m_video;
	delete m_audio;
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
	if (m_audio->id() != id || !m_audio->running())
		(void)m_audio->start(id);
	else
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
	if (m_video && !m_video->running())
		(void)m_video->start(id);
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
		const QString who = e->has_user && fzn_rpc_user_name(&m_rpc->c, e->user, name, sizeof name)
		                            ? QString::fromUtf8(name)
		                            : m_rung.value(id, tr("someone"));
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
			const QByteArray first = (e->state == FZN_RPC_RINGING_IN ? tr("you") : who).toUtf8();

			if (fzn_rpc_call_others_words(&m_rpc->c, e, first.constData(), said, sizeof said) > 0)
				others = QString::fromUtf8(said);
		}
		m_seen.insert(id, { who, e->state, up_at, e->kinds, group, others });
		auto rank = [](int state) {
			return state == FZN_RPC_RINGING_IN ? 3 : state == FZN_RPC_UP ? 2 : 1;
		};
		if (!chosen || rank(e->state) > rank(chosen->state))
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

			if (it->state == FZN_RPC_UP) {
				log(tr("The call in %1 ended: %2 (%3).").arg(g, words, elapsed_words(t - it->up_at)));
				m_ended = why == QLatin1String("gone")
				                  ? tr("Call in %1 lost after %2: the other end went away.").arg(g, elapsed_words(t - it->up_at))
				                  : tr("Call in %1 ended, %2.").arg(g, elapsed_words(t - it->up_at));
			} else if (it->state == FZN_RPC_RINGING_IN && fzn_rpc_missed(reason)) {
				log(tr("Missed call from %1 in %2: %3.").arg(it->who, g, words));
				m_ended = tr("Missed call from %1 in %2.").arg(it->who, g);
				if (m_missed_told)
					m_missed_told(tr("%1 in %2").arg(it->who, g), (it->kinds & 2) != 0);
			} else {
				log(tr("The call in %1 ended: %2.").arg(g, words));
				m_ended = it->state == FZN_RPC_RINGING_OUT && why == QLatin1String("declined")
				                  ? tr("Everyone rung in %1 declined.").arg(g)
				          : it->state == FZN_RPC_RINGING_OUT && why == QLatin1String("no-answer")
				                  ? tr("Nobody in %1 answered.").arg(g)
				          : it->state == FZN_RPC_RINGING_OUT && why == QLatin1String("unreachable")
				                  ? tr("Nobody in %1 could be reached.").arg(g)
				                  : tr("The call in %1: %2.").arg(g, words);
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
		if (it->state == FZN_RPC_UP && why == QLatin1String("gone"))
			m_ended = tr("Call with %1 lost after %2: their end went away.").arg(it->who, elapsed_words(t - it->up_at));
		else if (it->state == FZN_RPC_UP)
			m_ended = tr("Call with %1 ended, %2.").arg(it->who, elapsed_words(t - it->up_at));
		else if (it->state == FZN_RPC_RINGING_IN && fzn_rpc_missed(reason)) {
			m_ended = tr("Missed call from %1.").arg(it->who);
			/* TOLD ONCE, for the host's notice (sec 1262). */
			if (m_missed_told)
				m_missed_told(it->who, (it->kinds & 2) != 0);
		}
		else if (it->state == FZN_RPC_RINGING_OUT && why == QLatin1String("declined"))
			m_ended = tr("%1 declined.").arg(it->who);
		else if (it->state == FZN_RPC_RINGING_OUT && why == QLatin1String("busy"))
			m_ended = tr("%1 is busy.").arg(it->who);
		else if (it->state == FZN_RPC_RINGING_OUT && why == QLatin1String("no-answer"))
			m_ended = tr("%1 did not answer.").arg(it->who);
		else if (it->state == FZN_RPC_RINGING_OUT && why == QLatin1String("unreachable"))
			m_ended = tr("%1 could not be reached.").arg(it->who);
		else
			m_ended = tr("The call with %1: %2.").arg(it->who, QString::fromUtf8(fzn_rpc_ended_words(reason)));
		m_ended_at = t;
	}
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
	if (up)
		m_ticker->start();
	else
		m_ticker->stop();
	show_pictures();
	if (chosen) {
		say_shown();
		m_ended.clear();
	} else if (!m_ended.isEmpty() && t - m_ended_at < FZN_CALL_BAR_ENDED_S) {
		m_said->setText(m_ended);
	} else {
		m_ended.clear();
		m_said->clear();
	}
	/* WHAT EACH STATE OFFERS: a call up keeps Mute and Hang up under one
	 * ringing here, and Answer says it ends the one up. */
	m_answer->setVisible(m_state == FZN_RPC_RINGING_IN);
	m_decline->setVisible(m_state == FZN_RPC_RINGING_IN);
	say_answer();
	m_mute->setVisible(up != nullptr);
	m_speaker->setVisible(up && m_audio->can_choose_speaker());
	m_camera->setVisible(up && m_video);
	m_hang_up->setVisible(up || m_state == FZN_RPC_RINGING_OUT);
	/* RINGING HERE: the host told as it starts and stops, and the bar a
	 * screen while it rings, where allowed (sec 1247). */
	const bool ringing = m_state == FZN_RPC_RINGING_IN;
	as_screen(ringing && m_screen_allowed);
	if (ringing != m_ringing) {
		m_ringing = ringing;
		if (m_ringing_told)
			m_ringing_told(ringing);
	}
	/* HIDDEN WHILE THERE IS NOTHING TO SAY. */
	setVisible(!m_said->text().isEmpty());
	return true;
}

/* ANSWER, WHILE ANOTHER CALL IS UP, says it ends that one. */
QString fzn_call_bar::answer_ending(const seen &up)
{
	return up.group.isEmpty() ? tr("Answer and end the call with %1").arg(up.who)
	                          : tr("Answer and end the call in %1").arg(up.group);
}

/* AT A PHONE'S WIDTH, said as a sentence of its own: "Answer and end the
 * call with bo" on its button was cut at both ends in 411 dp and Decline
 * squeezed to a quarter (fuzzypickles, Android 13, sec 2101). */
QString fzn_call_bar::answer_ends(const seen &up)
{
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
	}
}

/* THE WORDS ABOVE THE BUTTONS AT A PHONE'S WIDTH, sec 2111: beside Mute,
 * Speaker, Camera and Hang up they had 60 pixels of 411, seven lines cut
 * at the top and the bottom with a long name or a notice (fuzzypickles,
 * Android 16). Beside them again at a desktop's. */
void fzn_call_bar::place_words()
{
	const bool beside = m_row->indexOf(m_said) >= 0;

	if (m_phone && beside) {
		m_row->removeWidget(m_said);
		m_col->insertWidget(m_col->indexOf(m_picture) + 1, m_said);
	} else if (!m_phone && !beside) {
		m_col->removeWidget(m_said);
		m_row->insertWidget(0, m_said, 1);
	}
}

/* THE CALL UP `id` IN WORDS: how long, and how this end is heard and what
 * is wrong, where the sound has said (sec 1491). */
QString fzn_call_bar::up_words(const QString &id) const
{
	const seen s = m_seen.value(id);
	/* HUNG UP HERE AND STILL HELD, sec 2028: said, with what is off. */
	const auto hung = m_hung.constFind(id);
	if (hung != m_hung.constEnd())
		return s.group.isEmpty() ? tr("Hung up here, but the node still holds the call with %1: %2. Your microphone and "
		                              "camera are off; Hang up again to end it.")
		                                   .arg(s.who, *hung)
		                         : tr("Hung up here, but the node still holds the call in %1: %2. Your microphone and "
		                              "camera are off; Hang up again to end it.")
		                                   .arg(s.group, *hung);
	const QString what = carries(s.kinds);
	const QString trouble = !m_audio->trouble().isEmpty() ? m_audio->trouble()
	                        : m_video                     ? m_video->trouble()
	                                                      : QString();
	QString line = s.group.isEmpty() ? tr("In a call with %1 (%2), %3.").arg(s.who, what, elapsed_words(now() - s.up_at))
	                                 : tr("In a call in %1 (%2), %3.").arg(s.group, what, elapsed_words(now() - s.up_at));

	if (!m_audio->quality().isEmpty())
		line += QStringLiteral(" (%1)").arg(m_audio->quality());
	/* THE OTHER END'S SOUND TAKEN BY ITS PHONE, as it said (sec 2105): the
	 * silence explained, not taken for a fault of this end's. */
	if (m_audio->other_away())
		line += QLatin1Char(' ')
		        + (s.group.isEmpty() ? tr("%1's phone has taken the call's sound for now -- another call, as a rule: "
		                                  "they hear nothing, and say nothing.")
		                                       .arg(s.who)
		                             : tr("A phone in the call has taken its sound for now -- another call, as a "
		                                  "rule: they hear nothing, and say nothing."));
	if (!trouble.isEmpty())
		line += QLatin1Char(' ') + trouble;
	return line;
}

/* THE LINE FOR THE CALL SHOWN, at the time now; one ringing here over a
 * call up says both, so the one up is not taken for gone (fuzzypickles'
 * media walk). */
void fzn_call_bar::say_shown()
{
	const QString what = carries(m_kinds);
	const QString under = m_up_id.isEmpty() || m_up_id == m_id ? QString() : QStringLiteral(". ") + up_words(m_up_id);

	/* A GROUP'S CALL as the group's, sec 1984: rung as one person's, each
	 * member heard somebody the bar did not name. */
	if (m_state == FZN_RPC_RINGING_IN && !m_group.isEmpty())
		m_said->setText(tr("%1 is calling everyone in %2 (%3)").arg(m_who, m_group, what) + under);
	/* AND WHO ELSE IT RINGS, sec 2054. */
	else if (m_state == FZN_RPC_RINGING_IN && !m_others.isEmpty())
		m_said->setText(tr("%1 is calling %2 (%3)").arg(m_who, m_others, what) + under);
	else if (m_state == FZN_RPC_RINGING_IN)
		m_said->setText(tr("%1 is calling you (%2)").arg(m_who, what) + under);
	/* A RING NOT YET GOT THERE SAID SO, sec 1997: "Calling bo..." until "no
	 * answer" read as though it rang where bo was away. */
	else if (m_state == FZN_RPC_RINGING_OUT && !m_group.isEmpty() && !m_reached)
		m_said->setText(tr("Calling everyone in %1 (%2): nobody reached yet...").arg(m_group, what));
	else if (m_state == FZN_RPC_RINGING_OUT && !m_group.isEmpty())
		m_said->setText(tr("Calling everyone in %1 (%2)...").arg(m_group, what));
	else if (m_state == FZN_RPC_RINGING_OUT && !m_reached)
		m_said->setText(tr("Calling %1 (%2): not reached yet...").arg(m_who, what));
	else if (m_state == FZN_RPC_RINGING_OUT && !m_others.isEmpty())
		m_said->setText(tr("Calling %1 (%2)...").arg(m_others, what));
	else if (m_state == FZN_RPC_RINGING_OUT)
		m_said->setText(tr("Calling %1 (%2)...").arg(m_who, what));
	else
		m_said->setText(up_words(m_id));
	/* A REFUSAL SAID FOR A FEW SECONDS, sec 2028, before the call it was of. */
	if (!m_refused.isEmpty() && now() - m_refused_at < FZN_CALL_BAR_ENDED_S)
		m_said->setText(m_refused + QLatin1Char(' ') + m_said->text());
	else
		m_refused.clear();
}

void fzn_call_bar::tick()
{
	if (!m_up_id.isEmpty() && !m_id.isEmpty()) {
		/* EACH SECOND TOO: coming back from the phone's settings may
		 * bring no refresh (sec 2100). */
		if (m_audio->running())
			m_audio->look_again();
		say_shown();
		show_pictures();
	}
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
	if (m_remote.isNull() && m_own.isNull()) {
		m_picture->clear();
		m_picture->hide();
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
}

void fzn_call_bar::log(const QString &line)
{
	if (m_log_told)
		m_log_told(line);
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
	m_said->setAlignment(on ? Qt::AlignCenter : Qt::AlignLeft | Qt::AlignVCenter);
	for (QPushButton *b : { m_answer, m_decline }) {
		b->setFont(big);
		b->setMinimumHeight(on ? 4 * QFontMetrics(big).height() : 0);
	}
	/* RED AND GREEN on the screen, whatever the scheme, as every phone's
	 * are: the colours are the buttons' meaning before their words. Each
	 * dark enough that its white words read at 4.5 to 1: #1e8e3e was 4.2
	 * (fuzzypickles' a11y walk). */
	m_decline->setStyleSheet(on ? QStringLiteral("QPushButton { background: #d93025; color: white; }") : QString());
	m_answer->setStyleSheet(on ? QStringLiteral("QPushButton { background: #188038; color: white; }") : QString());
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
		if (respond_to(other, "hangup"))
			log(tr("The call with %1 ended to answer %2.").arg(m_seen.value(other).who, m_who));
	refresh();
	if (held && !m_mute->isHidden())
		m_mute->setFocus(Qt::OtherFocusReason);
	else if (held && !m_hang_up->isHidden())
		m_hang_up->setFocus(Qt::OtherFocusReason);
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
		if (!respond_to(m_up_id, "hangup")) {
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

void fzn_call_bar::set_camera(bool on)
{
	if (m_video)
		m_video->set_camera(on);
	m_camera->blockSignals(true);
	m_camera->setChecked(on);
	m_camera->blockSignals(false);
	m_camera->setText(on ? tr("Stop camera") : tr("Camera"));
	m_camera_call = on ? m_up_id : QString();
	show_pictures();
}

QString fzn_call_bar::said() const { return m_said->text(); }

QStringList fzn_call_bar::buttons() const
{
	QStringList out;
	for (const QPushButton *b : { m_decline, m_answer, m_mute, m_speaker, m_camera, m_hang_up })
		if (!b->isHidden())
			out << b->text();
	return out;
}
