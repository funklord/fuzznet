/*
 * A DISPLAY OF A TEST'S OWN, sec 2182: an Xvfb, and the test itself run again on
 * it with an argument of its own. NEVER THE DESKTOP'S: no display from the
 * Xvfb, and nothing is run. What it starts goes when the test does, however
 * that ends.
 */
#ifndef FZN_GUI_TEST_OWN_DISPLAY_H
#define FZN_GUI_TEST_OWN_DISPLAY_H

#include <QCoreApplication>
#include <QGuiApplication>
#include <QLibrary>
#include <QProcess>
#include <QStandardPaths>
#include <QStringList>
#include <QTemporaryDir>
#include <QWindow>

#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <vector>
#ifdef __linux__
#include <sys/prctl.h>
#endif
#if defined(FZN_XCB_ON) && QT_VERSION >= QT_VERSION_CHECK(6, 2, 0)
#define FZN_TEST_X11
#include <QtGui/qguiapplication_platform.h>
#include <xcb/xcb.h>
#endif

/* A PROGRAM THAT GOES when this test does, however it ends. */
static inline void fzn_bounded(QProcess &p)
{
#ifdef __linux__
	p.setChildProcessModifier([]() { (void)prctl(PR_SET_PDEATHSIG, SIGKILL); });
#endif
	p.setProcessChannelMode(QProcess::SeparateChannels);
}

enum { FZN_NO_XVFB = -2, FZN_NO_DISPLAY = -1 };

/* THIS TEST AGAIN, with `args`, on a display of `screen` (1280x800x24): what it
 * came to, killed after `ms`; FZN_NO_XVFB where there is none to start. */
static inline int fzn_on_own_display(const QStringList &args, const QString &screen, int ms)
{
	const QString xvfb = QStandardPaths::findExecutable("Xvfb");
	QProcess x, self;
	int came = FZN_NO_DISPLAY;

	if (xvfb.isEmpty())
		return FZN_NO_XVFB;
	fzn_bounded(x);
	fzn_bounded(self);
	x.start("/bin/sh", { "-c", "exec \"$0\" -displayfd 1 -screen 0 \"$1\" -nolisten tcp 2>/dev/null", xvfb, screen });
	QByteArray number;
	while (!number.contains('\n') && x.waitForReadyRead(20000))
		number += x.readAll();
	number = number.trimmed();
	QProcessEnvironment env = QProcessEnvironment::systemEnvironment();
	env.insert("DISPLAY", ":" + QString::fromLatin1(number));
	env.insert("QT_QPA_PLATFORM", "xcb");
	/* BY WHICH Qt knows that windows can be captured. */
	env.insert("XDG_SESSION_TYPE", "x11");
	/* NOTHING OF THE DESKTOP this was started from: its session manager would
	 * be told of a window manager here. */
	for (const char *name : { "WAYLAND_DISPLAY", "XAUTHORITY", "SESSION_MANAGER", "TDE_FULL_SESSION",
	                          "XDG_CURRENT_DESKTOP", "DESKTOP_SESSION", "DCOPSERVER" })
		env.remove(QLatin1String(name));
	/* AND WHAT A WINDOW MANAGER WRITES of its own goes with the test. */
	QTemporaryDir home;
	for (const char *name : { "HOME", "XDG_CONFIG_HOME", "XDG_CACHE_HOME", "TDEHOME", "TDEROOTHOME", "TDETMP", "TDEVARTMP" })
		env.insert(QLatin1String(name), home.path());
	self.setProcessEnvironment(env);
	self.setProcessChannelMode(QProcess::ForwardedChannels);
	/* NEVER WITHOUT ONE: what is left is the desktop's. */
	if (!number.isEmpty()) {
		self.start(QCoreApplication::applicationFilePath(), args);
		if (!self.waitForFinished(ms))
			self.kill();
		self.waitForFinished(5000);
		came = self.exitStatus() == QProcess::NormalExit ? self.exitCode() : FZN_NO_DISPLAY;
	}
	x.terminate();
	if (!x.waitForFinished(5000))
		x.kill();
	x.waitForFinished(5000);
	return came;
}

#ifdef FZN_TEST_X11
/* X11's OWN WORDS, by the connection Qt has and the library it has open. */
struct fzn_test_x11 {
	QLibrary x{ QStringLiteral("xcb"), 1 };
	xcb_connection_t *c = qApp->nativeInterface<QNativeInterface::QX11Application>()->connection();
#define X11_CALL(name) decltype(&::name) name = reinterpret_cast<decltype(&::name)>(x.resolve(#name))
	X11_CALL(xcb_intern_atom);
	X11_CALL(xcb_intern_atom_reply);
	X11_CALL(xcb_change_property);
	X11_CALL(xcb_get_property);
	X11_CALL(xcb_get_property_reply);
	X11_CALL(xcb_get_property_value);
	X11_CALL(xcb_get_property_value_length);
	X11_CALL(xcb_send_event);
	X11_CALL(xcb_flush);
	X11_CALL(xcb_get_setup);
	X11_CALL(xcb_setup_roots_iterator);
#undef X11_CALL

	xcb_window_t root() const { return xcb_setup_roots_iterator(xcb_get_setup(c)).data->root; }
	xcb_atom_t atom(const char *name) const
	{
		xcb_intern_atom_reply_t *a = xcb_intern_atom_reply(c, xcb_intern_atom(c, 0, (uint16_t)strlen(name), name), nullptr);
		const xcb_atom_t is = a ? a->atom : (xcb_atom_t)XCB_ATOM_NONE;

		free(a);
		return is;
	}
	/* 32-bit words in `name` of `window`, 0 the root: what a window manager
	 * writes. */
	void write(WId window, const char *name, xcb_atom_t type, const std::vector<uint32_t> &words) const
	{
		const xcb_atom_t a = atom(name);

		(void)xcb_change_property(c, XCB_PROP_MODE_REPLACE, window ? (xcb_window_t)window : root(), a, type ? type : a, 32,
		                          (uint32_t)words.size(), words.data());
		(void)xcb_flush(c);
	}
	/* THE FIRST WORD of the root's `name`: `none` where it has none. */
	uint32_t read(const char *name, uint32_t none) const
	{
		xcb_get_property_reply_t *r = xcb_get_property_reply(c, xcb_get_property(c, 0, root(), atom(name), XCB_ATOM_ANY, 0, 1), nullptr);
		uint32_t is = none;

		if (r && xcb_get_property_value_length(r) >= 4)
			memcpy(&is, xcb_get_property_value(r), 4);
		free(r);
		return is;
	}
	/* THE WINDOW MANAGER ASKED for `name`, as a pager asks it. */
	void ask(const char *name, uint32_t word) const
	{
		xcb_client_message_event_t e;

		memset(&e, 0, sizeof(e));
		e.response_type = XCB_CLIENT_MESSAGE;
		e.format = 32;
		e.window = root();
		e.type = atom(name);
		e.data.data32[0] = word;
		(void)xcb_send_event(c, 0, root(), XCB_EVENT_MASK_SUBSTRUCTURE_REDIRECT | XCB_EVENT_MASK_SUBSTRUCTURE_NOTIFY,
		                     reinterpret_cast<const char *>(&e));
		(void)xcb_flush(c);
	}
};
#endif

#endif
