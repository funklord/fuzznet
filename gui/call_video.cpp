/* A call's picture: call_video.h, fuzznet sec 1237. */
#include "call_video.h"
#include "call_screen.h"
#include "camera_feed.h"
#include "picture_plain.h"

extern "C" {
#include "../local/rpc.h"
#include "../local/rpc_err.h"
#include "../local/rpc_media.h"
#include "../media/screen.h"
}

#include <QBuffer>
#include <QDateTime>
#include <QImageReader>
#include <QObject>
#include <QSocketNotifier>
#include <QTimer>

#include <string.h>

/* A SCREEN'S TILES LOOKED FOR this often while one is shown. */
#define SCREEN_TICK_MS 40

QByteArray fzn_video_encode(const QImage &image, size_t max)
{
	if (image.isNull())
		return QByteArray();
	const QImage small =
	        image.width() > FZN_CALL_VIDEO_WIDTH || image.height() > FZN_CALL_VIDEO_HEIGHT
	                ? image.scaled(FZN_CALL_VIDEO_WIDTH, FZN_CALL_VIDEO_HEIGHT, Qt::KeepAspectRatio, Qt::SmoothTransformation)
	                : image;
	/* THE BEST QUALITY THAT FITS, stepping down: a face reads at 40. */
	for (int quality = 80; quality >= 10; quality -= 10) {
		QByteArray out;
		QBuffer buf(&out);

		buf.open(QIODevice::WriteOnly);
		if (small.save(&buf, "JPG", quality) && (size_t)out.size() <= max)
			return out;
	}
	return QByteArray();
}

QImage fzn_video_decode(const uint8_t *media, size_t len)
{
	if (!media || !len || !fzn_picture_is_plain(media, len))
		return QImage();
	QByteArray bytes = QByteArray::fromRawData(reinterpret_cast<const char *>(media), (int)len);
	QBuffer buf(&bytes);

	buf.open(QIODevice::ReadOnly);
	QImageReader r(&buf, "JPG");
	const QSize size = r.size();

	if (!size.isValid() || size.width() > FZN_CALL_VIDEO_SIDE_MAX || size.height() > FZN_CALL_VIDEO_SIDE_MAX)
		return QImage();
	return r.read();
}

fzn_call_video::fzn_call_video(const QString &node_socket, QObject *owner)
    : m_node_socket(node_socket), m_owner(owner), m_media(new fzn_rpc_media)
{
	memset(m_media, 0, sizeof(*m_media));
	m_media->fd = -1;
	m_clock.start();
	m_screen = new fzn_call_screen(
	        [this](const uint8_t *media, size_t len, uint32_t at_ms) {
		        return m_open
		               && fzn_rpc_media_send(m_media, FZN_SCREEN_STREAM, m_screen_sent++, at_ms, media, len)
		                          == FZN_RPC_OK;
	        },
	        FZN_RPC_MEDIA_MAX);
	m_feed = new fzn_screen_feed(
	        m_owner, [this](const QImage &frame) { m_screen->show(frame); },
	        [this]() {
		        m_screen_trouble = m_feed->why();
		        stop_screen();
		        if (m_screen_stopped)
			        m_screen_stopped();
	        });
	m_screen_timer = new QTimer;
	m_screen_timer->setInterval(SCREEN_TICK_MS);
	QObject::connect(m_screen_timer, &QTimer::timeout, [this]() { screen_tick(); });
	m_again = new QTimer;
	m_again->setSingleShot(true);
	QObject::connect(m_again, &QTimer::timeout, [this]() { poll(); });
}

fzn_call_video::~fzn_call_video()
{
	m_screen_stopped = nullptr;
	stop();
	delete m_screen_timer;
	delete m_again;
	delete m_feed;
	delete m_screen;
	delete m_camera;
	delete m_media;
}

bool fzn_call_video::running() const { return m_open; }
bool fzn_call_video::reading_on() const { return m_again->isActive(); }
uint32_t fzn_call_video::refused() const { return m_refused + m_screen->refused(); }

bool fzn_call_video::start(const QString &id)
{
	fzn_rpc_t c;
	const QByteArray hex = id.toLatin1(), path = m_node_socket.toUtf8();

	stop();
	if (!m_closed_id.isEmpty() && id == m_closed_id)
		return false;
	m_closed_id.clear();
	fzn_rpc_init(&c);
	if ((size_t)path.size() >= sizeof(c.node_socket)) {
		m_trouble = QObject::tr("The node's socket path is too long.");
		return false;
	}
	memcpy(c.node_socket, path.constData(), (size_t)path.size());
	c.node_socket[path.size()] = '\0';
	if (fzn_rpc_media_open(&c, hex.constData(), m_media) != FZN_RPC_OK) {
		m_trouble = QString::fromUtf8(c.error[0] ? c.error : "the node would not open the call's picture");
		/* SAID ONCE, not tried at every refresh: a node from before sec
		 * 1113 has no channel, and the call is sound only. */
		m_closed_id = id;
		return false;
	}
	return opened(id);
}

bool fzn_call_video::attach(int fd, const QString &id)
{
	uint8_t call[8];
	const QByteArray hex = QByteArray::fromHex(id.toLatin1());

	stop();
	if (hex.size() != 8) {
		m_trouble = QObject::tr("That is not a call.");
		return false;
	}
	memcpy(call, hex.constData(), 8);
	if (fzn_rpc_media_attach(nullptr, m_media, fd, call) != FZN_RPC_OK) {
		m_trouble = QObject::tr("The node would not open the call's picture.");
		return false;
	}
	return opened(id);
}

bool fzn_call_video::opened(const QString &id)
{
	m_id = id;
	m_open = true;
	m_picture_at_ms = -1;
	/* ANOTHER CALL'S PEOPLE have the same numbers. */
	m_pictures.clear();
	m_pictures_at.clear();
	m_showing = false;
	/* A CHANNEL OPEN FOR IT, by `start` or `attach`: no longer closed. */
	m_closed_id.clear();
	m_trouble.clear();
	m_sent = m_received = 0;
	m_started_ms = QDateTime::currentMSecsSinceEpoch();
	/* READ AS IT ARRIVES: a frame late is worth nothing, and the node closes
	 * a channel nobody reads rather than keeping it (sec 1113). */
	m_notifier = new QSocketNotifier(fzn_rpc_media_fd(m_media), QSocketNotifier::Read, m_owner);
	QObject::connect(m_notifier, &QSocketNotifier::activated, [this]() { poll(); });
	if (m_camera_wanted)
		set_camera(true);
	return true;
}

void fzn_call_video::stop()
{
	const bool shown = screen_shown();

	/* THE SCREEN WITH THE CHANNEL, sec 2182: another call, or the same one's
	 * channel opened again, shows none until it is asked for. */
	stop_screen();
	m_screen_timer->stop();
	m_screen->forget();
	if (m_camera)
		m_camera->stop();
	delete m_notifier;
	m_notifier = nullptr;
	if (m_open)
		fzn_rpc_media_close(m_media);
	m_open = false;
	m_again->stop();
	m_picture_at_ms = -1;
	if (shown && m_screen_stopped)
		m_screen_stopped();
}

void fzn_call_video::poll()
{
	fzn_rpc_media_frame_t f;
	QElapsedTimer spent;
	int r;

	m_again->stop();
	if (m_notifier)
		m_notifier->setEnabled(true);
	spent.start();
	while (m_open && (r = fzn_rpc_media_recv(m_media, &f)) != 0) {
		if (r < 0) {
			/* THE CHANNEL CLOSED: the call ended, or the node let it go --
			 * not opened again for this call (sec 1491). */
			m_trouble = QObject::tr("The call's picture stopped.");
			m_closed_id = m_id;
			stop();
			return;
		}
		picture(f);
		/* THE WINDOW'S OWN WORK BETWEEN, for as long as this took: what a
		 * peer sends is never all it does, with Hang up in it. What stands
		 * in the channel meanwhile is the node's to let go. */
		if (m_open && spent.elapsed() >= FZN_CALL_VIDEO_READ_MS) {
			m_notifier->setEnabled(false);
			m_again->start((int)qMin<qint64>(spent.elapsed(), 500));
			return;
		}
	}
}

/* ONE FRAME off the channel: a screen's word, or a camera's picture. */
void fzn_call_video::picture(const fzn_rpc_media_frame &f)
{
	if (f.stream == FZN_SCREEN_STREAM) {
		m_screen->heard(f.from, f.media, f.media_len, f.at_ms, clock_ms());
		return;
	}
	if (f.stream != 2u)
		return;
	const QImage picture = fzn_video_decode(f.media, f.media_len);
	if (picture.isNull()) {
		m_refused++;
		return;
	}
	m_received++;
	/* A SCREEN'S SMALL PICTURE, for programs from before: here it only
	 * stands in for tiles still on their way. */
	if (m_screen->overview(f.from, picture, clock_ms()))
		return;
	m_picture_at_ms = QDateTime::currentMSecsSinceEpoch();
	m_pictures.insert(f.from, picture);
	m_pictures_at.insert(f.from, m_picture_at_ms);
	if (m_told_from)
		m_told_from(f.from, picture);
	/* ONE PARTICIPANT SHOWN, until it falls silent. */
	if (!m_showing || f.from == m_shown
	    || m_picture_at_ms - m_pictures_at.value(m_shown, 0) > FZN_CALL_VIDEO_SHOWN_MS) {
		m_showing = true;
		m_shown = f.from;
		if (m_told)
			m_told(picture);
	}
}

bool fzn_call_video::send_picture(const QImage &image)
{
	if (!m_open)
		return false;
	const QByteArray frame = fzn_video_encode(image, FZN_RPC_MEDIA_MAX);
	if (frame.isEmpty())
		return false;
	const uint32_t at = (uint32_t)(QDateTime::currentMSecsSinceEpoch() - m_started_ms);
	if (fzn_rpc_media_send(m_media, 2, m_sent, at, reinterpret_cast<const uint8_t *>(frame.constData()),
	                       (size_t)frame.size())
	    != FZN_RPC_OK)
		return false;
	m_sent++;
	return true;
}

qint64 fzn_call_video::picture_age_ms() const
{
	return m_picture_at_ms < 0 ? -1 : QDateTime::currentMSecsSinceEpoch() - m_picture_at_ms;
}

qint64 fzn_call_video::picture_age_ms(uint16_t from) const
{
	return m_open && m_pictures_at.contains(from) ? QDateTime::currentMSecsSinceEpoch() - m_pictures_at.value(from) : -1;
}

uint64_t fzn_call_video::clock_ms() const { return (uint64_t)m_clock.elapsed() + 1u; }

bool fzn_call_video::screen_shown() const { return m_screen->showing(); }

QImage fzn_call_video::their_screen() const { return m_screen->picture(clock_ms()); }

bool fzn_call_video::show_screen(const fzn_screen_feed::choice &what)
{
	stop_screen();
	m_screen_trouble.clear();
	if (!m_open) {
		m_screen_trouble = m_trouble.isEmpty() ? QObject::tr("The call carries no picture.") : m_trouble;
		return false;
	}
	/* ONE PICTURE AT A TIME, the camera's gone before the screen's comes. */
	set_camera(false);
	/* BEGUN FIRST, as the capture may give a picture while it starts. */
	m_screen->begin();
	m_small_ms = 0;
	if (!m_feed->start(what)) {
		m_screen_trouble = m_feed->why();
		stop_screen();
		return false;
	}
	m_screen_timer->start();
	return true;
}

void fzn_call_video::stop_screen()
{
	const bool shown = m_screen->showing();

	m_feed->stop();
	m_screen->end();
	/* THE END SAID at once, and again on the timer. */
	if (shown && m_open)
		screen_tick();
}

void fzn_call_video::screen_tick()
{
	if (!m_screen->tick(clock_ms())) {
		m_screen_timer->stop();
		return;
	}
	const QImage now = m_screen->own();
	const qint64 at = (qint64)clock_ms();

	if (!m_screen->showing() || now.isNull())
		return;
	/* NOT WITH THE FIRST TILES: a program of now would take it for the
	 * camera's before it has heard of a screen. */
	if (!m_small_ms) {
		m_small_ms = at - FZN_CALL_SCREEN_SMALL_MS + 5 * SCREEN_TICK_MS;
		return;
	}
	if (at - m_small_ms < FZN_CALL_SCREEN_SMALL_MS)
		return;
	m_small_ms = at;
	const QImage small = now.scaled(FZN_CALL_VIDEO_WIDTH, FZN_CALL_VIDEO_HEIGHT, Qt::KeepAspectRatio, Qt::SmoothTransformation);
	const QByteArray frame = fzn_video_encode(small, FZN_CALL_SCREEN_SMALL_MAX);

	if (frame.isEmpty() || !m_open)
		return;
	m_screen->spent((size_t)frame.size());
	if (fzn_rpc_media_send(m_media, 2, m_sent, (uint32_t)(QDateTime::currentMSecsSinceEpoch() - m_started_ms),
	                       reinterpret_cast<const uint8_t *>(frame.constData()), (size_t)frame.size())
	    == FZN_RPC_OK)
		m_sent++;
}

void fzn_call_video::set_camera(bool on)
{
	if (on)
		stop_screen();
	m_camera_wanted = on;
	if (!on) {
		if (m_camera)
			m_camera->stop();
		return;
	}
	/* EACH FRAME SENT, and shown to its own person as a mirror shows. */
	auto each = [this](const QImage &frame) {
		(void)send_picture(frame);
		if (m_own_told)
			m_own_told(m_camera->front() ? frame.mirrored(true, false) : frame);
	};
	if (!m_camera)
		m_camera = new fzn_camera_feed(m_owner, each, [this]() { m_trouble = m_camera->why(); });
	/* NO CHANNEL YET: started with the next one (`opened`). */
	if (!m_open)
		return;
	if (!m_camera->start())
		m_trouble = m_camera->why();
}

bool fzn_call_video::camera_on() const { return m_camera && m_camera->running(); }
