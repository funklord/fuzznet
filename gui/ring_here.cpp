/* This device is looked for: see ring_here.h. */
#include "ring_here.h"
#include "audio_device.h"
#include "media_ready.h"
#include "contrast.h"
#include "hush.h"
#include "plain_label.h"
#include "rpc_ask.h"
#include "span_words.h"
#include "own_way.h"
#include "tab_as_read.h"

#include <qtkit/qtkit_announce.h>

#include <QEvent>
#include <QHBoxLayout>
#include <QIODevice>
#include <QKeyEvent>
#include <QLabel>
#include <QMetaObject>
#include <QPushButton>
#include <QScrollArea>
#include <QSpacerItem>
#include <QStringList>
#include <QTimer>
#include <QVBoxLayout>

#include <cmath>
#include <cstring>
#include <vector>

#ifdef FZN_CAMERA_ON
#include <QAudioSink>
#include <QMediaDevices>
#endif

/* HOW OFTEN THE NODE IS TOLD that it still sounds, in refreshes of a second: it forgets a program
 * that says nothing for fifteen. */
#define SAY_EVERY 5
#define NOTES_RATE 48000
/* KEYS MEANT FOR WHAT THIS CAME OVER end nothing: none is taken until none came for this long. */
#define KEYS_STILL_MS 2000

namespace {

/* TWO NOTES BY TURNS, over and over: read by whatever plays it, on whichever thread. */
class ring_notes : public QIODevice {
public:
	ring_notes(int factor, int channels)
	{
		const int per = NOTES_RATE * factor;

		m_pcm.reserve((size_t)(per * channels));
		for (int i = 0; i < per; i++) {
			const double t = (double)i / per;
			const int part = (int)(t * 8.0); /* eighths of a second: four of sound, four still */
			const double hz = part % 2 ? 1319.0 : 988.0, in = t * 8.0 - part;
			const double edge = qMin(1.0, qMin(in, 1.0 - in) * 12.0);
			const double v = part < 4 ? 0.8 * edge * std::sin(2.0 * 3.14159265358979 * hz * t) : 0.0;

			for (int c = 0; c < channels; c++)
				m_pcm.push_back((qint16)(v * 32767.0));
		}
		(void)open(QIODevice::ReadOnly);
	}
	bool isSequential() const override { return true; }
	qint64 bytesAvailable() const override { return (qint64)(m_pcm.size() * 2u) + QIODevice::bytesAvailable(); }

protected:
	qint64 readData(char *out, qint64 cap) override
	{
		qint64 n = 0;

		for (; n + 2 <= cap; n += 2) {
			memcpy(out + n, &m_pcm[m_at], 2);
			m_at = (m_at + 1u) % m_pcm.size();
		}
		return n;
	}
	qint64 writeData(const char *, qint64) override { return -1; }

private:
	std::vector<qint16> m_pcm;
	size_t m_at = 0;
};

struct asked_here {
	QStringList who, keys;
	unsigned left = 0;
};

void kept(void *ctx, const fzn_rpc_ring_t *r)
{
	auto *a = static_cast<asked_here *>(ctx);

	/* ONE THAT IS REFUSED stands in the same list, and rings nothing. */
	if (!r->here || !r->left_s || r->state >= FZN_RPC_RING_ENDED)
		return;
	QString name = r->name[0] ? QString::fromUtf8(r->name) : QString::fromLatin1(r->key, 16);
	/* A NAME TOO LONG FOR A PHONE'S LINE, cut and seen to be. */
	if (name.size() > 20)
		name = name.left(19) + QChar(0x2026);
	a->who << name;
	a->keys << QString::fromLatin1(r->key);
	a->left = qMax(a->left, r->left_s);
}

} // namespace

fzn_ring_here::fzn_ring_here(fzn_notebook_view_ask_t ask, void *ask_ctx, QWidget *over)
    : QWidget(over), m_rpc(new fzn_gui_rpc)
{
	fzn_gui_rpc_init(m_rpc, ask, ask_ctx);
	/* BEFORE IT HAS TO SOUND, sec 2208: asked for as it rings, the devices held the window. */
	if (!fzn_audio_no_devices)
		(void)fzn_media_ready();
	setObjectName(QStringLiteral("ring_here"));
	setAutoFillBackground(true);
	/* IN A PLACE THAT SCROLLS, for a phone on its side at twice the letters: nothing else of it is
	 * ever out of reach (`fit`). */
	m_scroll = new QScrollArea(this);
	m_scroll->setFrameShape(QFrame::NoFrame);
	m_scroll->setWidgetResizable(true);
	m_scroll->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
	m_scroll->setFocusPolicy(Qt::NoFocus);
	m_page = new QWidget;
	m_scroll->setWidget(m_page);
	auto *col = new QVBoxLayout(m_page);
	m_title = fzn_plain_label(m_page);
	m_title->setObjectName(QStringLiteral("ring_here_title"));
	m_words = fzn_plain_label(m_page);
	m_words->setObjectName(QStringLiteral("ring_here_words"));
	m_end = new QPushButton(tr("Stop ringing"), m_page);
	m_end->setObjectName(QStringLiteral("ring_here_end"));
	QFont big = font();
	if (big.pointSizeF() > 0)
		big.setPointSizeF(big.pointSizeF() * 1.6);
	else if (big.pixelSize() > 0)
		big.setPixelSize(big.pixelSize() * 8 / 5);
	m_title->setFont(big);
	m_end->setFont(big);
	/* FOUND WITHOUT LOOKING FOR IT, as Answer is (call_bar): large, and its white on this green
	 * reads at 4.5 to 1. */
	m_end->setStyleSheet(fzn_solid_button(QStringLiteral("#188038")));
	m_end->setDefault(true);
	/* THE WHOLE OF A PHONE'S WIDTH, and no bar across a desktop's. */
	m_end->setMaximumWidth(480);
	m_end->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Preferred);
	m_after = fzn_plain_label(m_page);
	m_after->setObjectName(QStringLiteral("ring_here_after"));
	m_end->installEventFilter(this);
	m_after->setText(tr("Stopped, it can be made to ring again; stopped twice running, not for ten minutes. \"No more\" is "
	                    "undone in the list of your devices, where a stolen one is also marked as lost."));
	for (QLabel *l : { m_title, m_words, m_after }) {
		l->setWordWrap(true);
		l->setAlignment(Qt::AlignCenter);
	}
	col->addStretch(1);
	col->addWidget(m_title);
	col->addWidget(m_words);
	auto *row = new QHBoxLayout;
	row->addStretch(0);
	row->addWidget(m_end, 1);
	row->addStretch(0);
	col->addLayout(row);
	/* APART FROM THE LARGE ONE, so that a thumb aiming for that finds no other. */
	m_apart = new QSpacerItem(0, 0, QSizePolicy::Minimum, QSizePolicy::Fixed);
	col->addSpacerItem(m_apart);
	m_nos = new QVBoxLayout;
	col->addLayout(m_nos);
	col->addWidget(m_after);
	col->addStretch(1);
	m_tick = new QTimer(this);
	m_tick->setInterval(1000);
	connect(m_tick, &QTimer::timeout, [this]() {
		/* THE NODE GONE while it rings: ended here when its time is, as it would be. */
		if (!refresh() && m_ringing && (m_left = m_left ? m_left - 1u : 0u) == 0)
			finish();
	});
	connect(m_end, &QPushButton::clicked, [this]() { (void)end(); });
	if (over)
		over->installEventFilter(this);
	hide();
	fzn_tab_as_read(this);
}

fzn_ring_here::~fzn_ring_here()
{
	sound(false);
	delete m_rpc;
}

void fzn_ring_here::note(const QString &line)
{
	if (m_log)
		m_log(line);
}

QString fzn_ring_here::said() const { return m_title->text() + QLatin1Char(' ') + m_words->text(); }

/* A BUTTON FOR EACH THAT ASKS, made anew only as who asks changes: one is pressed. */
void fzn_ring_here::offer(const QStringList &keys, const QStringList &names)
{
	if (keys == m_offered)
		return;
	m_offered = keys;
	m_no.clear();
	while (QLayoutItem *old = m_nos->takeAt(0)) {
		if (QLayout *line = old->layout())
			while (QLayoutItem *in = line->takeAt(0)) {
				if (in->widget()) {
					in->widget()->hide();
					in->widget()->deleteLater();
				}
				delete in;
			}
		delete old;
	}
	for (int i = 0; i < keys.size(); i++) {
		auto *no = new QPushButton(tr("No more from %1").arg(QString(names[i]).replace(QLatin1Char('&'), QStringLiteral("&&"))), m_page);
		auto *line = new QHBoxLayout;
		const QString key = keys[i];

		no->setObjectName(QStringLiteral("ring_here_no_%1").arg(i));
		no->setMinimumHeight(5 * QFontMetrics(font()).height() / 2);
		no->setMaximumWidth(480);
		no->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Preferred);
		/* ENTER PRESSES THE ONE THAT HAS THE FOCUS, as space does: outside a dialogue Qt gives it
		 * to no button by itself. The focus begins at the large one. */
		no->setAutoDefault(true);
		m_no << no;
		no->installEventFilter(this);
		connect(no, &QPushButton::clicked, [this, key]() { (void)no_more(key); });
		line->addStretch(0);
		line->addWidget(no, 1);
		line->addStretch(0);
		m_nos->addLayout(line);
	}
	fit();
}

/* THE WHOLE OF IT IN THE WINDOW, with letters twice as large too: the words that say what a press
 * does were cut off under the buttons. The room about them goes first, and what still does not
 * fit -- a phone on its side -- scrolls. */
void fzn_ring_here::fit()
{
	const int big = QFontMetrics(m_end->font()).height(), line = QFontMetrics(font()).height();

	for (const bool tight : { false, true }) {
		m_end->setMinimumHeight(tight ? 2 * big : 4 * big);
		m_apart->changeSize(0, tight ? line / 2 : 2 * line, QSizePolicy::Minimum, QSizePolicy::Fixed);
		m_page->layout()->invalidate();
		if (m_page->layout()->heightForWidth(width()) <= height())
			break;
	}
}

QSize fzn_ring_here::minimumSizeHint() const { return QSize(m_page->minimumSizeHint().width(), QWidget::minimumSizeHint().height()); }

void fzn_ring_here::resizeEvent(QResizeEvent *event)
{
	QWidget::resizeEvent(event);
	m_scroll->setGeometry(rect());
	fit();
}

bool fzn_ring_here::focusNextPrevChild(bool next)
{
	QList<QPushButton *> all{ m_end };

	for (QPushButton *no : m_no)
		if (no->isVisible())
			all << no;
	const int at = (int)all.indexOf(qobject_cast<QPushButton *>(window()->focusWidget())), n = (int)all.size();
	QPushButton *const to = all[at < 0 ? 0 : (at + (next ? 1 : n - 1)) % n];

	to->setFocus(next ? Qt::TabFocusReason : Qt::BacktabFocusReason);
	m_scroll->ensureWidgetVisible(to);
	return true;
}

void fzn_ring_here::cover()
{
	if (parentWidget())
		setGeometry(parentWidget()->rect());
	raise();
}

void fzn_ring_here::cover_again()
{
	if (m_ringing)
		cover();
}

bool fzn_ring_here::eventFilter(QObject *watched, QEvent *event)
{
	/* SOMEBODY TYPING as it begins goes on for a word or two: their next space ended the ring, and
	 * the one that asked was told that somebody had ended it, and refused for ten minutes. */
	if (event->type() == QEvent::KeyPress && watched != parentWidget() && m_keys_wait) {
		if (m_key_last.elapsed() < KEYS_STILL_MS) {
			m_key_last.start();
			return true;
		}
		m_keys_wait = false;
	}
	/* OVER EVERY PAGE, one shown since it began too. */
	const bool moved = event->type() == QEvent::Resize || event->type() == QEvent::ChildAdded;

	if (m_ringing && watched == parentWidget() && moved)
		QMetaObject::invokeMethod(this, [this]() { cover_again(); }, Qt::QueuedConnection);
	return QWidget::eventFilter(watched, event);
}

/* THE SOUND, begun or ended: whether it is heard is what the node is told. */
void fzn_ring_here::sound(bool on)
{
	/* ENDED ONCE, however often it is asked: a host's hook counts. */
	if (!on && !m_begun)
		return;
	m_begun = on;
	if (m_sound) {
		m_sounding = m_sound(on) && on;
		return;
	}
	m_sounding = false;
#ifdef FZN_CAMERA_ON
	if (auto *sink = qobject_cast<QAudioSink *>(m_sink))
		sink->stop();
	delete m_sink;
	delete m_notes;
	m_sink = nullptr;
	m_notes = nullptr;
	if (!on || fzn_audio_no_devices)
		return;
	const QAudioDevice out = QMediaDevices::defaultAudioOutput();
	QAudioFormat f;
	const int factor = out.isNull() ? 0 : fzn_audio_factor(out, &f, NOTES_RATE);

	if (!factor)
		return;
	auto *sink = new QAudioSink(out, f);
	m_sink = sink;
	m_notes = new ring_notes(factor, f.channelCount());
	sink->start(m_notes);
	m_sounding = sink->error() == QAudio::NoError;
#else
	(void)on;
#endif
}

void fzn_ring_here::begin(const QString &who)
{
	m_ringing = true;
	m_why.clear();
	m_who = who;
	fzn_hush();
	sound(true);
	note(m_sounding ? tr("%1 looks for this device: it rings.").arg(fzn_own_way(who))
	                : tr("%1 looks for this device: shown, and nothing here can sound.").arg(fzn_own_way(who)));
	m_since_said = SAY_EVERY;
	cover();
	show();
	/* THE FOCUS TAKEN, so that nothing is typed into a page nobody sees, and given back after. */
	m_was = window()->focusWidget();
	m_keys_wait = true;
	m_key_last.start();
	m_end->setFocus(Qt::OtherFocusReason);
	m_scroll->ensureWidgetVisible(m_end);
	m_tick->start();
	if (m_told)
		m_told(true, who);
}

void fzn_ring_here::finish()
{
	m_ringing = false;
	m_tick->stop();
	sound(false);
	note(tr("This device is looked for no more."));
	const bool held = isAncestorOf(window()->focusWidget());
	hide();
	if (held && m_was && m_was->isVisible())
		m_was->setFocus(Qt::OtherFocusReason);
	m_was = nullptr;
	if (m_told)
		m_told(false, m_who);
	m_who.clear();
	m_left = 0;
}

bool fzn_ring_here::refresh()
{
	asked_here a;

	if (fzn_rpc_ring_list(&m_rpc->c, kept, &a) != FZN_RPC_OK)
		return false;
	if (a.who.isEmpty()) {
		if (m_ringing)
			finish();
		return true;
	}
	const QString who = a.who.join(tr(" and "));
	const bool anew = !m_ringing, other = m_ringing && who != m_who;
	bool joined = false;

	for (const QString &key : a.keys)
		joined = joined || !m_offered.contains(key);
	/* ANOTHER ASKS after a stop the node did not take: that quiet was of the first, and the device
	 * the second looks for made no sound and said why of somebody else. */
	if (!anew && joined) {
		m_why.clear();
		if (!m_begun) {
			sound(true);
			note(m_sounding ? tr("%1 looks for this device: it rings.").arg(fzn_own_way(who))
			                : tr("%1 looks for this device: shown, and nothing here can sound.").arg(fzn_own_way(who)));
			m_since_said = SAY_EVERY;
		}
	}
	offer(a.keys, a.who);

	m_left = a.left;
	if (anew)
		begin(who);
	m_who = who;
	m_title->setText(a.who.size() > 1 ? tr("%1 are looking for this device.").arg(fzn_own_way(who))
	                                  : tr("%1 is looking for this device.").arg(fzn_own_way(who)));
	m_words->setText(m_why.isEmpty() ? tr("It ends by itself in %1.").arg(fzn_span_words(a.left)) : m_why);
	if (anew || other)
		qtkit_announce(m_title, m_title->text());
	fit();
	/* SAID AGAIN AND AGAIN while it does: a program that ended tells nobody. */
	if (++m_since_said >= SAY_EVERY) {
		m_since_said = 0;
		if (fzn_rpc_ring_take(&m_rpc->c, m_sounding ? 1 : 0) != FZN_RPC_OK)
			note(tr("The node was not told that this device rings: %1").arg(QString::fromUtf8(fzn_gui_rpc_silent(m_rpc))));
	}
	return true;
}

bool fzn_ring_here::end()
{
	if (!m_ringing)
		return false;
	/* STILL AT ONCE, whatever the node says: it is in somebody's hand. */
	sound(false);
	if (fzn_rpc_ring_end(&m_rpc->c) != FZN_RPC_OK) {
		m_why = tr("It is quiet here, but the device that asked was not told: %1").arg(QString::fromUtf8(fzn_gui_rpc_silent(m_rpc)));
		m_words->setText(m_why);
		qtkit_announce(m_words, m_why);
		note(m_why);
		return false;
	}
	finish();
	return true;
}

bool fzn_ring_here::no_more(const QString &key)
{
	const QByteArray which = key.toLatin1();

	if (!m_ringing)
		return false;
	/* STILL AT ONCE where nobody else asks. */
	if (m_offered.size() < 2)
		sound(false);
	if (fzn_rpc_ring_bar(&m_rpc->c, which.constData(), 1) != FZN_RPC_OK) {
		m_why = tr("It is not refused: %1").arg(QString::fromUtf8(fzn_gui_rpc_silent(m_rpc)));
		m_words->setText(m_why);
		qtkit_announce(m_words, m_why);
		note(m_why);
		return false;
	}
	note(tr("%1 makes this device ring no more, until it is let again in the list of your devices.").arg(key.left(16)));
	(void)refresh();
	return true;
}
