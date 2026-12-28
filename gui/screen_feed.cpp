/* This device's screen as a stream of pictures: screen_feed.h, sec 2182. */
#include "screen_feed.h"

#include <QGuiApplication>
#include <QImage>
#include <QObject>
#include <QPointer>
#include <QScreen>
#include <QTimer>

#include <memory>
#include <mutex>

/* QScreenCapture is of Qt 6.5, QWindowCapture of 6.6. */
#if defined(FZN_CAMERA_ON) && QT_VERSION >= QT_VERSION_CHECK(6, 6, 0)
#define FZN_SCREEN_ON
#endif

#ifdef FZN_SCREEN_ON
#include <QMediaCaptureSession>
#include <QScreenCapture>
#include <QVideoFrame>
#include <QVideoSink>
#include <QWindowCapture>
#ifdef Q_OS_ANDROID
#include <QJniObject>
#include <QtCore/qnativeinterface.h>
#endif
#endif
#ifdef FZN_DBUS_ON
#include <QDBusConnection>
#include <QDBusMessage>
#include <QDBusPendingCallWatcher>
#include <QDBusVariant>
#endif

/* FEW A SECOND: a screen is read, and each picture is compared with the one
 * before it, tile by tile. */
#define FRAME_EVERY_MS 200
#define LOCK_EVERY_MS 1000

static std::vector<fzn_screen_feed::choice> test_choices;
static std::function<bool()> test_locked;
static bool android_allowed;

void fzn_screen_feed::set_test_choices(const std::vector<choice> &choices) { test_choices = choices; }
void fzn_screen_feed::set_test_locked(std::function<bool()> locked) { test_locked = std::move(locked); }
void fzn_screen_feed::allow_android(bool allowed) { android_allowed = allowed; }

#ifdef FZN_SCREEN_ON
/* THE NEWEST FRAME, written on the capture's thread and taken on the window's,
 * as camera_feed's (sec 1409); shared, so one that comes as the feed stops
 * finds it there, and is let go. */
struct newest_screen {
	std::mutex lock;
	QVideoFrame frame;
	bool live = true;
};
#endif

struct fzn_screen_feed::impl {
	QObject *owner;
	each_t each;
	stopped_t stopped;
	QString why;
	bool on = false;
	QTimer *lock_tick;
	/* WHICH SHOWING an answer about the lock is to. */
	std::shared_ptr<bool> asking;
#ifdef FZN_SCREEN_ON
	QScreenCapture *screen = nullptr;
	QWindowCapture *window = nullptr;
	QMediaCaptureSession *session = nullptr;
	QVideoSink *sink = nullptr;
	QTimer *tick = nullptr;
	std::shared_ptr<newest_screen> newest;
#endif
};

fzn_screen_feed::fzn_screen_feed(QObject *owner, each_t each, stopped_t stopped) : m(new impl)
{
	m->owner = owner;
	m->each = std::move(each);
	m->stopped = std::move(stopped);
	m->lock_tick = new QTimer;
	m->lock_tick->setInterval(LOCK_EVERY_MS);
	QObject::connect(m->lock_tick, &QTimer::timeout, [this]() { look_at_lock(); });
}

fzn_screen_feed::~fzn_screen_feed()
{
	stop();
	delete m->lock_tick;
	delete m;
}

QString fzn_screen_feed::why() const { return m->why; }
bool fzn_screen_feed::running() const { return m->on; }

/* BY THE PLATFORM'S NAME: a character grid, an offscreen test and a plain
 * framebuffer each have one of their own, and none of them a screen that can
 * be captured. */
bool fzn_screen_feed::offered()
{
	if (!test_choices.empty())
		return true;
#ifdef FZN_SCREEN_ON
	const QString on = QGuiApplication::platformName();

	if (on == QLatin1String("android"))
		return android_allowed;
	return on == QLatin1String("xcb") || on.startsWith(QLatin1String("wayland")) || on == QLatin1String("windows")
	       || on == QLatin1String("cocoa");
#else
	return false;
#endif
}

std::vector<fzn_screen_feed::choice> fzn_screen_feed::choices()
{
	std::vector<choice> out;

	if (!test_choices.empty())
		return test_choices;
#ifdef FZN_SCREEN_ON
	if (!offered())
		return out;
	const QString on = QGuiApplication::platformName();

	/* WHERE THE SYSTEM ASKS ITSELF, one word for it: Wayland names no screen
	 * to a program, and Android has the one. */
	if (on.startsWith(QLatin1String("wayland"))) {
		out.push_back({ QObject::tr("The screen, or a window: the desktop asks which"), false, 0, QString(), QRect() });
		return out;
	}
	const QList<QScreen *> screens = QGuiApplication::screens();
	for (int i = 0; i < screens.size(); i++) {
		const QRect at = screens[i]->geometry();
		const QString size = QStringLiteral("%1 x %2").arg(at.width()).arg(at.height());

		out.push_back({ screens.size() == 1 ? QObject::tr("The whole screen (%1)").arg(size)
		                                    : QObject::tr("Screen %1, %2 (%3)").arg(i + 1).arg(screens[i]->name(), size),
		                false, i, screens[i]->name(), at });
	}
	if (on == QLatin1String("android"))
		return out;
	const QList<QCapturableWindow> windows = QWindowCapture::capturableWindows();
	for (int i = 0; i < windows.size(); i++)
		if (windows[i].isValid() && !windows[i].description().trimmed().isEmpty())
			out.push_back({ QObject::tr("Window: %1").arg(windows[i].description()), true, i, windows[i].description(),
			                QRect() });
#endif
	return out;
}

bool fzn_screen_feed::start(const choice &what)
{
	stop();
	m->why.clear();
	if (!test_choices.empty()) {
		m->on = true;
		m->asking = std::make_shared<bool>(true);
		m->lock_tick->start();
		return true;
	}
#ifndef FZN_SCREEN_ON
	(void)what;
	m->why = QObject::tr("This build cannot show the screen.");
	return false;
#else
	if (!offered()) {
		m->why = QObject::tr("This device has no screen that can be shown.");
		return false;
	}
	m->session = new QMediaCaptureSession(m->owner);
	m->sink = new QVideoSink(m->owner);
	/* THE ONE CHOSEN, by its name where the list moved on since. */
	if (what.window) {
		const QList<QCapturableWindow> now = QWindowCapture::capturableWindows();
		int pick = what.number < now.size() && now[what.number].description() == what.name ? what.number : -1;

		for (int i = 0; pick < 0 && i < now.size(); i++)
			if (now[i].description() == what.name)
				pick = i;
		if (pick < 0) {
			stop();
			m->why = QObject::tr("The window is gone: %1").arg(what.name);
			return false;
		}
		m->window = new QWindowCapture(m->owner);
		m->window->setWindow(now[pick]);
		m->session->setWindowCapture(m->window);
		QObject::connect(m->window, &QWindowCapture::errorOccurred, m->owner,
		                 [this](QWindowCapture::Error, const QString &words) {
			                 ended(QObject::tr("The window is shown no more: %1").arg(words));
		                 });
	} else {
		QScreen *pick = nullptr;

		for (QScreen *s : QGuiApplication::screens())
			if (s->name() == what.name)
				pick = s;
		if (!pick && !what.name.isEmpty()) {
			stop();
			m->why = QObject::tr("The screen is gone: %1").arg(what.name);
			return false;
		}
		m->screen = new QScreenCapture(m->owner);
		if (pick)
			m->screen->setScreen(pick);
		m->session->setScreenCapture(m->screen);
		QObject::connect(m->screen, &QScreenCapture::errorOccurred, m->owner,
		                 [this](QScreenCapture::Error, const QString &words) {
			                 ended(QObject::tr("The screen is not shown: %1").arg(words));
		                 });
	}
	m->session->setVideoSink(m->sink);
	m->newest = std::make_shared<newest_screen>();
	{
		std::shared_ptr<newest_screen> newest = m->newest;

		QObject::connect(
		        m->sink, &QVideoSink::videoFrameChanged, m->sink,
		        [newest](const QVideoFrame &f) {
			        std::lock_guard<std::mutex> hold(newest->lock);

			        if (newest->live)
				        newest->frame = f;
		        },
		        Qt::DirectConnection);
	}
	m->tick = new QTimer(m->owner);
	m->tick->setInterval(FRAME_EVERY_MS);
	QObject::connect(m->tick, &QTimer::timeout, m->owner, [this]() {
		QVideoFrame f;

		if (!m->newest)
			return;
		{
			std::lock_guard<std::mutex> hold(m->newest->lock);

			f = m->newest->frame;
			m->newest->frame = QVideoFrame();
		}
		if (f.isValid())
			frame(f.toImage());
	});
	m->on = true;
	m->asking = std::make_shared<bool>(true);
	m->tick->start();
	m->lock_tick->start();
	/* LAST, as a failure is told from inside it. */
	if (m->window)
		m->window->start();
	else if (m->screen)
		m->screen->start();
	return m->on;
#endif
}

void fzn_screen_feed::stop()
{
	m->on = false;
	m->lock_tick->stop();
	if (m->asking)
		*m->asking = false;
	m->asking.reset();
#ifdef FZN_SCREEN_ON
	/* CUT OFF AT ONCE and deleted later, as camera_feed's: this is also
	 * called from the capture's own signal. */
	if (m->newest) {
		std::lock_guard<std::mutex> hold(m->newest->lock);

		m->newest->live = false;
		m->newest->frame = QVideoFrame();
	}
	m->newest.reset();
	if (m->tick) {
		m->tick->stop();
		m->tick->deleteLater();
	}
	if (m->sink)
		QObject::disconnect(m->sink, nullptr, nullptr, nullptr);
	if (m->screen) {
		QObject::disconnect(m->screen, nullptr, m->owner, nullptr);
		m->screen->stop();
		m->screen->deleteLater();
	}
	if (m->window) {
		QObject::disconnect(m->window, nullptr, m->owner, nullptr);
		m->window->stop();
		m->window->deleteLater();
	}
	if (m->session)
		m->session->deleteLater();
	if (m->sink)
		m->sink->deleteLater();
	m->tick = nullptr;
	m->screen = nullptr;
	m->window = nullptr;
	m->session = nullptr;
	m->sink = nullptr;
#endif
}

void fzn_screen_feed::ended(const QString &why)
{
	if (!m->on)
		return;
	stop();
	m->why = why;
	if (m->stopped)
		m->stopped();
}

void fzn_screen_feed::frame(const QImage &picture)
{
	if (m->on && !picture.isNull() && m->each)
		m->each(picture);
}

#ifdef FZN_DBUS_ON
/* THE SCREEN SAVERS THAT SAY whether they are on, each by its own desktop's
 * name, and logind, which most lockers tell. Asked of those that run: none
 * is started by the asking. */
static const struct {
	const char *service, *path, *interface;
} savers[] = {
	{ "org.freedesktop.ScreenSaver", "/ScreenSaver", "org.freedesktop.ScreenSaver" },
	{ "org.freedesktop.ScreenSaver", "/org/freedesktop/ScreenSaver", "org.freedesktop.ScreenSaver" },
	{ "org.gnome.ScreenSaver", "/org/gnome/ScreenSaver", "org.gnome.ScreenSaver" },
	{ "org.cinnamon.ScreenSaver", "/org/cinnamon/ScreenSaver", "org.cinnamon.ScreenSaver" },
	{ "org.mate.ScreenSaver", "/org/mate/ScreenSaver", "org.mate.ScreenSaver" },
	{ "org.xfce.ScreenSaver", "/org/xfce/ScreenSaver", "org.xfce.ScreenSaver" },
};

static void ask_locked(const QDBusConnection &bus, QDBusMessage call, std::function<void(bool)> told)
{
	if (!bus.isConnected())
		return;
	call.setAutoStartService(false);
	QDBusPendingCallWatcher *answer = new QDBusPendingCallWatcher(bus.asyncCall(call, LOCK_EVERY_MS * 3));
	QObject::connect(answer, &QDBusPendingCallWatcher::finished, answer, [answer, told](QDBusPendingCallWatcher *) {
		const QDBusMessage reply = answer->reply();

		answer->deleteLater();
		if (reply.type() != QDBusMessage::ReplyMessage || reply.arguments().isEmpty())
			return;
		QVariant is = reply.arguments().constFirst();
		if (is.canConvert<QDBusVariant>())
			is = is.value<QDBusVariant>().variant();
		told(is.toBool());
	});
}
#endif

void fzn_screen_feed::look_at_lock()
{
	if (!m->on)
		return;
	const QString words = QObject::tr("The screen was locked, and is shown no more.");

	if (test_locked) {
		if (test_locked())
			ended(words);
		return;
	}
#if defined(FZN_SCREEN_ON) && defined(Q_OS_ANDROID)
	QJniObject context = QNativeInterface::QAndroidApplication::context();
	QJniObject guard = !context.isValid()
	                           ? QJniObject()
	                           : context.callObjectMethod("getSystemService", "(Ljava/lang/String;)Ljava/lang/Object;",
	                                                      QJniObject::fromString(QStringLiteral("keyguard")).object<jstring>());

	if (guard.isValid() && guard.callMethod<jboolean>("isKeyguardLocked", "()Z"))
		ended(words);
#endif
#ifdef FZN_DBUS_ON
	/* AN ANSWER to a showing that ended meanwhile, or to a feed that is gone,
	 * is nothing. */
	const std::shared_ptr<bool> asking = m->asking;
	const auto told = [this, asking, words](bool locked) {
		if (locked && *asking)
			ended(words);
	};

	for (const auto &s : savers)
		ask_locked(QDBusConnection::sessionBus(),
		           QDBusMessage::createMethodCall(QLatin1String(s.service), QLatin1String(s.path),
		                                          QLatin1String(s.interface), QStringLiteral("GetActive")),
		           told);
	QDBusMessage hint = QDBusMessage::createMethodCall(
	        QStringLiteral("org.freedesktop.login1"), QStringLiteral("/org/freedesktop/login1/session/auto"),
	        QStringLiteral("org.freedesktop.DBus.Properties"), QStringLiteral("Get"));
	hint << QStringLiteral("org.freedesktop.login1.Session") << QStringLiteral("LockedHint");
	ask_locked(QDBusConnection::systemBus(), hint, told);
#endif
}
