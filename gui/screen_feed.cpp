/* This device's screen as a stream of pictures: screen_feed.h, sec 2182. */
#include "screen_feed.h"

#include <QGuiApplication>
#include <QImage>
#include <QObject>
#include <QLibrary>
#include <QPointer>
#include <QProcess>
#include <QScreen>
#include <QStandardPaths>
#include <QTimer>

#include <memory>
#include <mutex>
#include <stdlib.h>
#include <string.h>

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
/* X11's own words, through the library Qt's plugin has open: only its headers
 * are needed to build. */
#if defined(FZN_SCREEN_ON) && defined(FZN_XCB_ON)
#define FZN_SCREEN_X11
#include <QtGui/qguiapplication_platform.h>
#include <xcb/xcb.h>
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

#ifdef FZN_SCREEN_X11
/* X11's OWN WORDS, by the connection Qt has and the library it has open. */
struct x11_calls {
	QLibrary x{ QStringLiteral("xcb"), 1 };
#define X11_CALL(name) decltype(&::name) name = reinterpret_cast<decltype(&::name)>(x.resolve(#name))
	X11_CALL(xcb_get_setup);
	X11_CALL(xcb_setup_roots_iterator);
	X11_CALL(xcb_intern_atom);
	X11_CALL(xcb_intern_atom_reply);
	X11_CALL(xcb_get_selection_owner);
	X11_CALL(xcb_get_selection_owner_reply);
	X11_CALL(xcb_query_tree);
	X11_CALL(xcb_query_tree_reply);
	X11_CALL(xcb_query_tree_children);
	X11_CALL(xcb_query_tree_children_length);
	X11_CALL(xcb_get_window_attributes);
	X11_CALL(xcb_get_window_attributes_reply);
	X11_CALL(xcb_get_geometry);
	X11_CALL(xcb_get_geometry_reply);
	X11_CALL(xcb_get_property);
	X11_CALL(xcb_get_property_reply);
	X11_CALL(xcb_get_property_value);
	X11_CALL(xcb_get_property_value_length);
	X11_CALL(xcb_translate_coordinates);
	X11_CALL(xcb_translate_coordinates_reply);
	X11_CALL(xcb_get_image);
	X11_CALL(xcb_get_image_reply);
	X11_CALL(xcb_get_image_data);
	X11_CALL(xcb_get_image_data_length);
#undef X11_CALL
	bool all = xcb_get_setup && xcb_setup_roots_iterator && xcb_intern_atom && xcb_intern_atom_reply
	           && xcb_get_selection_owner && xcb_get_selection_owner_reply && xcb_query_tree && xcb_query_tree_reply
	           && xcb_query_tree_children && xcb_query_tree_children_length && xcb_get_window_attributes
	           && xcb_get_window_attributes_reply && xcb_get_geometry && xcb_get_geometry_reply && xcb_get_property
	           && xcb_get_property_reply && xcb_get_property_value && xcb_get_property_value_length && xcb_translate_coordinates
	           && xcb_translate_coordinates_reply && xcb_get_image && xcb_get_image_reply && xcb_get_image_data
	           && xcb_get_image_data_length;
};

static const x11_calls &x11()
{
	static const x11_calls calls;
	return calls;
}

/* THE CONNECTION, null where this is not X11. */
static xcb_connection_t *x11_connection()
{
	auto *app = qGuiApp ? qGuiApp->nativeInterface<QNativeInterface::QX11Application>() : nullptr;

	return app && x11().all ? app->connection() : nullptr;
}

/* AN ANSWER, freed when it is done with; none where the window went meanwhile. */
template <class T> struct x11_free {
	void operator()(T *p) const { free(p); }
};
template <class R, class C>
static std::unique_ptr<R, x11_free<R>> x11_reply(R *(*take)(xcb_connection_t *, C, xcb_generic_error_t **), xcb_connection_t *c,
                                                 C cookie)
{
	xcb_generic_error_t *wrong = nullptr;
	std::unique_ptr<R, x11_free<R>> r(take(c, cookie, &wrong));

	free(wrong);
	return r;
}

static xcb_atom_t x11_atom(xcb_connection_t *c, const char *name)
{
	const auto r = x11_reply(x11().xcb_intern_atom_reply, c, x11().xcb_intern_atom(c, 1, (uint16_t)strlen(name), name));

	return r ? r->atom : (xcb_atom_t)XCB_ATOM_NONE;
}

static std::vector<xcb_window_t> x11_children(xcb_connection_t *c, xcb_window_t of)
{
	const auto r = x11_reply(x11().xcb_query_tree_reply, c, x11().xcb_query_tree(c, of));

	if (!r)
		return {};
	const xcb_window_t *at = x11().xcb_query_tree_children(r.get());
	return std::vector<xcb_window_t>(at, at + x11().xcb_query_tree_children_length(r.get()));
}

/* THE BYTES of a window's `name`, 0 the root's; at most 64 KB. */
static QByteArray x11_words(xcb_connection_t *c, xcb_window_t w, const char *name)
{
	const xcb_atom_t atom = x11_atom(c, name);
	const auto r = x11_reply(x11().xcb_get_property_reply, c,
	                         x11().xcb_get_property(c, 0, w ? w : x11().xcb_setup_roots_iterator(x11().xcb_get_setup(c)).data->root,
	                                                atom, XCB_ATOM_ANY, 0, 16384));

	return r ? QByteArray(static_cast<const char *>(x11().xcb_get_property_value(r.get())),
	                      x11().xcb_get_property_value_length(r.get()))
	         : QByteArray();
}

/* EVERY WINDOW and the titles it goes by, read once for a menu: read for each of
 * its lines, 80 windows held the window most of a second (sec 2196). */
struct x11_window_title {
	xcb_window_t w;
	QString now, before, latin;
};

static std::vector<x11_window_title> x11_titles(xcb_connection_t *c)
{
	const QByteArray listed = x11_words(c, 0, "_NET_CLIENT_LIST");
	std::vector<x11_window_title> out;

	for (qsizetype at = 0; at + 4 <= listed.size(); at += 4) {
		xcb_window_t w;

		memcpy(&w, listed.constData() + at, 4);
		const QByteArray now = x11_words(c, w, "_NET_WM_NAME"), before = x11_words(c, w, "WM_NAME");
		out.push_back({ w, QString::fromUtf8(now), QString::fromUtf8(before), QString::fromLatin1(before) });
	}
	return out;
}

/* THE WINDOW WITH THIS TITLE, which Qt does not say: only where there is one,
 * and 0 for two, as either could be the one that is not to be seen. */
static xcb_window_t x11_titled(const std::vector<x11_window_title> &all, const QString &title)
{
	xcb_window_t found = 0;

	for (const x11_window_title &one : all) {
		if (one.now != title && one.before != title && one.latin != title)
			continue;
		if (found)
			return 0;
		found = one.w;
	}
	return found;
}

/* A WINDOW'S PICTURE, as large as it is, with what is of it on the screen: Qt's
 * capture gives none where any is outside. Null with why: gone, hidden, or none
 * of it there. ONLY that much of it, where that is not empty: a monitor's place
 * in the root. */
enum x11_had { X11_HAD, X11_GONE, X11_HIDDEN, X11_OUTSIDE };

static QImage x11_window(xcb_connection_t *c, xcb_window_t w, const QRect &only, enum x11_had *had)
{
	const auto look = x11_reply(x11().xcb_get_window_attributes_reply, c, x11().xcb_get_window_attributes(c, w));
	const auto at = x11_reply(x11().xcb_get_geometry_reply, c, x11().xcb_get_geometry(c, w));

	*had = X11_GONE;
	if (!look || !at)
		return QImage();
	*had = X11_HIDDEN;
	if (look->map_state != XCB_MAP_STATE_VIEWABLE)
		return QImage();
	const auto on = x11_reply(x11().xcb_translate_coordinates_reply, c, x11().xcb_translate_coordinates(c, w, at->root, 0, 0));
	const auto all = x11_reply(x11().xcb_get_geometry_reply, c, x11().xcb_get_geometry(c, at->root));

	*had = X11_OUTSIDE;
	if (!on || !all)
		return QImage();
	const QRect whole = only.isEmpty() ? QRect(0, 0, at->width, at->height) : only;
	const QRect part = whole.translated(on->dst_x, on->dst_y).intersected(QRect(0, 0, all->width, all->height));
	if (part.isEmpty() || (at->depth != 24 && at->depth != 32))
		return QImage();
	const auto got = x11_reply(x11().xcb_get_image_reply, c,
	                           x11().xcb_get_image(c, XCB_IMAGE_FORMAT_Z_PIXMAP, w, (int16_t)(part.x() - on->dst_x),
	                                               (int16_t)(part.y() - on->dst_y), (uint16_t)part.width(), (uint16_t)part.height(), ~0u));
	/* IT MOVED BETWEEN: the next look has it. */
	if (!got || x11().xcb_get_image_data_length(got.get()) < 4 * part.width() * part.height()) {
		*had = X11_HAD;
		return QImage();
	}
	QImage out(whole.size(), QImage::Format_RGB32);
	*had = X11_HAD;
	if (out.isNull())
		return out;
	out.fill(Qt::black);
	const uint8_t *from = x11().xcb_get_image_data(got.get());
	for (int y = 0; y < part.height(); y++) {
		QRgb *to = reinterpret_cast<QRgb *>(out.scanLine(y + part.y() - on->dst_y - whole.y())) + (part.x() - on->dst_x - whole.x());

		memcpy(to, from + 4 * (size_t)y * (size_t)part.width(), 4u * (size_t)part.width());
		for (int x = 0; x < part.width(); x++)
			to[x] |= 0xff000000u;
	}
	return out;
}
#endif

static std::vector<fzn_screen_feed::choice> test_choices;
static std::function<bool()> test_locked;
static bool android_allowed, test_holes, test_asks;

void fzn_screen_feed::set_test_choices(const std::vector<choice> &choices) { test_choices = choices; }
void fzn_screen_feed::set_test_locked(std::function<bool()> locked) { test_locked = std::move(locked); }
void fzn_screen_feed::set_test_holes(bool holes) { test_holes = holes; }
void fzn_screen_feed::set_test_asks(bool asks) { test_asks = asks; }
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
	/* TRINITY BEING ASKED, one at a time. */
	QPointer<QProcess> trinity;
#ifdef FZN_SCREEN_ON
	QScreenCapture *screen = nullptr;
	QWindowCapture *window = nullptr;
	QMediaCaptureSession *session = nullptr;
	QVideoSink *sink = nullptr;
	QTimer *tick = nullptr;
	std::shared_ptr<newest_screen> newest;
	/* THE WINDOW SHOWN, where X11's own word for it is known; and whether it is
	 * read here, a part of it being outside the screen. */
	unsigned x11 = 0;
	bool in_part = false;
	QRect place; /* a monitor's, in the root window; empty for a window */
	/* WHAT TELLS of the screens there are, while one is shown. */
	QObject *screens = nullptr;
#endif
	bool was_active = false; /* the person's session had the screen, this showing */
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

bool fzn_screen_feed::asks()
{
	const QString on = QGuiApplication::platformName();

	return test_asks || on == QLatin1String("android") || on.startsWith(QLatin1String("wayland"));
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
#ifdef FZN_SCREEN_X11
	xcb_connection_t *const c = windows.isEmpty() ? nullptr : x11_connection();
	const std::vector<x11_window_title> titles = c ? x11_titles(c) : std::vector<x11_window_title>();
#endif
	for (int i = 0; i < windows.size(); i++)
		if (windows[i].isValid() && !windows[i].description().trimmed().isEmpty()) {
			unsigned x11 = 0;
#ifdef FZN_SCREEN_X11
			x11 = x11_titled(titles, windows[i].description());
#endif
			out.push_back({ QObject::tr("Window: %1").arg(windows[i].description()), true, i, windows[i].description(),
			                QRect(), std::make_shared<const QCapturableWindow>(windows[i]), x11 });
		}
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
	/* THE ONE CHOSEN: a window itself, never another by its title; a screen by
	 * its name where the list moved on since. */
	if (what.window) {
		const auto *held = static_cast<const QCapturableWindow *>(what.held.get());

		if (!held || !held->isValid()) {
			stop();
			m->why = QObject::tr("The window is gone: %1").arg(what.name);
			return false;
		}
		m->x11 = what.x11;
		m->window = new QWindowCapture(m->owner);
		m->window->setWindow(*held);
		m->session->setWindowCapture(m->window);
		QObject::connect(m->window, &QWindowCapture::errorOccurred, m->owner,
		                 [this](QWindowCapture::Error, const QString &words) {
			                 window_failed(words);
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
			                 screen_failed(words);
		                 });
		if (pick) {
			m->place = QRect(pick->geometry().topLeft(), pick->geometry().size() * pick->devicePixelRatio());
			watch_screens();
		}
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
		if (m->in_part) {
			look_at_window();
			return;
		}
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
	m->was_active = false;
	/* LET GO OF, not waited for: it goes when it has ended. */
	if (m->trinity)
		m->trinity->kill();
#ifdef FZN_SCREEN_ON
	/* CUT OFF AT ONCE and deleted later, as camera_feed's: this is also
	 * called from the capture's own signal. */
	if (m->newest) {
		std::lock_guard<std::mutex> hold(m->newest->lock);

		m->newest->live = false;
		m->newest->frame = QVideoFrame();
	}
	m->newest.reset();
	m->x11 = 0;
	m->in_part = false;
	m->place = QRect();
	/* LATER: its own signal may be what stops it. */
	if (m->screens) {
		QObject::disconnect(qGuiApp, nullptr, m->screens, nullptr);
		for (const QScreen *one : QGuiApplication::screens())
			QObject::disconnect(one, nullptr, m->screens, nullptr);
		m->screens->deleteLater();
		m->screens = nullptr;
	}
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

/* QT CANNOT READ THE WINDOW, and says one thing for all of it. Partly outside the
 * screen, as one dragged aside is, it goes on with the part that is there,
 * read here; else it ends, with what became of it. */
void fzn_screen_feed::window_failed(const QString &words)
{
#ifdef FZN_SCREEN_X11
	if (m->on && m->window && m->x11 && x11_connection()) {
		QObject::disconnect(m->window, nullptr, m->owner, nullptr);
		m->in_part = true;
		look_at_window();
		return;
	}
	if (m->on && x11_connection()) {
		ended(QObject::tr("The window is shown no more: it was closed or minimised, is on another desktop, or is partly off the screen."));
		return;
	}
#endif
	ended(QObject::tr("The window is shown no more: %1").arg(words));
}

/* A MONITOR QT CANNOT READ: on X11 it reads the first and no other (6.8.2), as it
 * takes the second for another display's. All are parts of one root window. */
void fzn_screen_feed::screen_failed(const QString &words)
{
#ifdef FZN_SCREEN_X11
	xcb_connection_t *c = x11_connection();

	if (m->on && m->screen && !m->place.isEmpty() && c) {
		QObject::disconnect(m->screen, nullptr, m->owner, nullptr);
		m->x11 = x11().xcb_setup_roots_iterator(x11().xcb_get_setup(c)).data->root;
		m->in_part = true;
		look_at_window();
		return;
	}
#endif
	ended(QObject::tr("The screen is not shown: %1").arg(words));
}

/* THE WINDOW READ HERE, for as long as it is shown. */
void fzn_screen_feed::look_at_window()
{
#ifdef FZN_SCREEN_X11
	xcb_connection_t *c = x11_connection();
	enum x11_had had = X11_GONE;
	const QImage now = c ? x11_window(c, m->x11, m->place, &had) : QImage();

	if (had == X11_GONE)
		ended(QObject::tr("The window was closed, and is shown no more."));
	else if (had == X11_HIDDEN)
		ended(QObject::tr("The window was minimised or is on another desktop, and is shown no more."));
	else if (had == X11_OUTSIDE)
		ended(QObject::tr("The window is off the screen, and is shown no more."));
	else
		frame(now);
#endif
}

/* THE SCREENS CHANGED while one is shown: ended, whichever changed. What was at
 * its place may be another by then, which nobody chose. */
void fzn_screen_feed::watch_screens()
{
#ifdef FZN_SCREEN_ON
	if (QGuiApplication::platformName() == QLatin1String("android"))
		return; /* one, which turns */
	const auto changed = [this]() { ended(QObject::tr("The screens of this computer changed, and none is shown any more.")); };

	m->screens = new QObject(m->owner);
	QObject::connect(qGuiApp, &QGuiApplication::screenAdded, m->screens, changed);
	QObject::connect(qGuiApp, &QGuiApplication::screenRemoved, m->screens, changed);
	for (const QScreen *one : QGuiApplication::screens())
		QObject::connect(one, &QScreen::geometryChanged, m->screens, changed);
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

static void ask_whether(const QDBusConnection &bus, QDBusMessage call, std::function<void(bool)> told)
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

/* TRINITY'S SCREEN SAVER speaks only DCOP, KDE 3's, for which the desktop has a
 * command: asked where that desktop runs, one at a time, and let go of where it
 * does not answer. It says that the screen is blanked, with a lock or without. */
void fzn_screen_feed::ask_trinity(const QString &words)
{
#if defined(Q_OS_UNIX) && !defined(Q_OS_ANDROID) && !defined(Q_OS_DARWIN)
	const QByteArray desktop = qgetenv("XDG_CURRENT_DESKTOP");

	if (m->trinity || (qgetenv("TDE_FULL_SESSION").isEmpty() && !desktop.contains("TDE") && !desktop.contains("Trinity")))
		return;
	QString dcop = QStandardPaths::findExecutable(QStringLiteral("dcop"));
	if (dcop.isEmpty())
		dcop = QStandardPaths::findExecutable(
		        QStringLiteral("dcop"), { qEnvironmentVariable("TDEDIR", QStringLiteral("/opt/trinity")) + QStringLiteral("/bin") });
	if (dcop.isEmpty())
		return;
	/* THE OWNER'S, as one let go of ends after the feed, and the loop may have ended before it. */
	auto *p = new QProcess(m->owner);
	const std::shared_ptr<bool> asking = m->asking;

	m->trinity = p;
	QObject::connect(p, QOverload<int, QProcess::ExitStatus>::of(&QProcess::finished), p, [this, p, asking, words](int code, QProcess::ExitStatus how) {
		const bool locked = how == QProcess::NormalExit && code == 0 && p->readAllStandardOutput().trimmed() == "true";

		p->deleteLater();
		if (!*asking)
			return;
		m->trinity = nullptr;
		if (locked)
			ended(words);
	});
	QObject::connect(p, &QProcess::errorOccurred, p, [p](QProcess::ProcessError why) {
		if (why == QProcess::FailedToStart)
			p->deleteLater();
	});
	QTimer::singleShot(LOCK_EVERY_MS * 4, p, &QProcess::kill);
	p->setStandardErrorFile(QProcess::nullDevice());
	p->start(dcop, { QStringLiteral("kdesktop"), QStringLiteral("KScreensaverIface"), QStringLiteral("isBlanked") },
	         QIODevice::ReadOnly);
#else
	(void)words;
#endif
}

#ifdef FZN_SCREEN_X11
/* WHETHER A WINDOW MANAGER HAS `w`: it marks what it manages, which is `w` or
 * lies in the frame it put round it, a window or two down. */
static bool x11_managed(xcb_connection_t *c, xcb_window_t w, xcb_atom_t mark, int depth)
{
	const auto r = x11_reply(x11().xcb_get_property_reply, c, x11().xcb_get_property(c, 0, w, mark, XCB_ATOM_ANY, 0, 1));

	if (r && r->type != XCB_ATOM_NONE)
		return true;
	if (depth > 0)
		for (const xcb_window_t in : x11_children(c, w))
			if (x11_managed(c, in, mark, depth - 1))
				return true;
	return false;
}

/* A WINDOW OVER ALL THE OTHERS that covers a whole screen and that no window
 * manager has, as a locker's: xscreensaver, i3lock and xlock draw themselves
 * so, and tell nobody. From the top: what is small lies over a locker too; the
 * first a window manager has says that there is none. What a compositor draws
 * on, over it all, the server does not list. */
static bool x11_covered()
{
	xcb_connection_t *c = x11_connection();

	if (!c)
		return false;
	const std::vector<xcb_window_t> all =
	        x11_children(c, x11().xcb_setup_roots_iterator(x11().xcb_get_setup(c)).data->root);
	std::vector<xcb_get_window_attributes_cookie_t> looks;
	std::vector<xcb_get_geometry_cookie_t> places;
	const xcb_atom_t mark = x11_atom(c, "WM_STATE");
	bool covered = false, done = false;

	/* ALL ASKED AT ONCE, and each answer taken: two ways there and back,
	 * however many windows. */
	for (const xcb_window_t w : all) {
		looks.push_back(x11().xcb_get_window_attributes(c, w));
		places.push_back(x11().xcb_get_geometry(c, w));
	}
	for (size_t i = all.size(); i-- > 0u;) {
		const auto look = x11_reply(x11().xcb_get_window_attributes_reply, c, looks[i]);
		const auto at = x11_reply(x11().xcb_get_geometry_reply, c, places[i]);

		if (done || !look || !at || look->map_state != XCB_MAP_STATE_VIEWABLE || look->_class != XCB_WINDOW_CLASS_INPUT_OUTPUT)
			continue;
		const QRect place(at->x, at->y, at->width + 2 * at->border_width, at->height + 2 * at->border_width);
		bool whole = false;
		for (const QScreen *s : QGuiApplication::screens())
			whole = whole || place.contains(QRect(s->geometry().topLeft(), s->geometry().size() * s->devicePixelRatio()));
		if (!look->override_redirect || (mark && x11_managed(c, all[i], mark, 2)))
			done = true;
		else if (whole)
			covered = done = true;
	}
	return covered;
}
#endif

unsigned fzn_screen_feed::manager()
{
#ifdef FZN_SCREEN_X11
	if (xcb_connection_t *c = x11_connection()) {
		const QByteArray is = x11_words(c, 0, "_NET_SUPPORTING_WM_CHECK");
		xcb_window_t w = 0;
		uint32_t pid = 0;

		if (is.size() == 4)
			memcpy(&w, is.constData(), 4);
		/* ONE THAT IS GONE leaves its word on the screen, and not on the window
		 * it names. */
		if (!w || x11_words(c, w, "_NET_SUPPORTING_WM_CHECK") != is)
			return 0;
		/* THE NEXT ONE'S WINDOW may have the same number: its process has not. */
		const QByteArray process = x11_words(c, w, "_NET_WM_PID");
		if (process.size() == 4)
			memcpy(&pid, process.constData(), 4);
		return w ^ (pid * 2654435761u);
	}
#endif
	return 0;
}

/* WHETHER WINDOWS ARE DRAWN APART: a compositor says so by owning a name. */
bool fzn_screen_feed::holes()
{
	if (!test_choices.empty())
		return test_holes;
#ifdef FZN_SCREEN_X11
	if (xcb_connection_t *c = x11_connection()) {
		const xcb_atom_t name = x11_atom(c, "_NET_WM_CM_S0");
		const auto r = name ? x11_reply(x11().xcb_get_selection_owner_reply, c, x11().xcb_get_selection_owner(c, name)) : nullptr;

		return !r || r->owner == XCB_WINDOW_NONE;
	}
#endif
	return false;
}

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
	ask_trinity(words);
#ifdef FZN_SCREEN_X11
	if (test_choices.empty() && x11_covered()) {
		ended(QObject::tr("Something covered the whole screen, as a lock does, and it is shown no more."));
		return;
	}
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
		ask_whether(QDBusConnection::sessionBus(),
		           QDBusMessage::createMethodCall(QLatin1String(s.service), QLatin1String(s.path),
		                                          QLatin1String(s.interface), QStringLiteral("GetActive")),
		           told);
	const auto of_session = [](const char *property) {
		QDBusMessage call = QDBusMessage::createMethodCall(
		        QStringLiteral("org.freedesktop.login1"), QStringLiteral("/org/freedesktop/login1/session/auto"),
		        QStringLiteral("org.freedesktop.DBus.Properties"), QStringLiteral("Get"));
		call << QStringLiteral("org.freedesktop.login1.Session") << QLatin1String(property);
		return call;
	};
	ask_whether(QDBusConnection::systemBus(), of_session("LockedHint"), told);
	/* ANOTHER PERSON'S SESSION HAS THE SCREEN: the one who chose is not
	 * there. Only where theirs had it since: one that logind never calls
	 * active is not one that was left. */
	ask_whether(QDBusConnection::systemBus(), of_session("Active"), [this, asking](bool active) {
		if (!*asking)
			return;
		if (!active && m->was_active)
			ended(QObject::tr("Another session has the screen, and it is shown no more."));
		else
			m->was_active = active;
	});
#endif
}
