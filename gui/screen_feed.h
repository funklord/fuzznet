/*
 * This device's screen, or one window of it, as a stream of pictures: fuzznet
 * sec 2182. What `camera_feed` is to a camera, and through the same Qt 6
 * Multimedia (FZN_CAMERA_ON), for showing one's screen in a call.
 *
 * NOTHING IS LOOKED AT until `start` is given one of `choices`, which a person
 * chose; nothing chooses, remembers or starts by itself.
 *
 * WHERE THERE IS SUCH A THING: X11, Windows, macOS; Wayland, where the desktop
 * asks which screen in a window of its own, through its portal, and says no
 * where it has none; Android only where the host says its manifest names the
 * service Qt's documentation asks for (`allow_android`), Android itself then
 * asking the person each time. Nowhere else -- a character grid has no screen
 * to show -- and `offered` says so.
 *
 * IT STOPS WITH THE SCREEN'S LOCK where that can be known: asked once a second
 * while it runs, of the desktop's screen saver by its D-Bus name and of logind
 * (FZN_DBUS_ON), of Trinity's by its own command, or of Android's
 * KeyguardManager. On X11 a window over all the others that no window manager
 * has is taken for a lock that tells nobody (FZN_XCB_ON).
 *
 * NO Q_OBJECT AND THEREFORE NO moc: signals are taken with lambdas.
 */
#ifndef FZN_GUI_SCREEN_FEED_H
#define FZN_GUI_SCREEN_FEED_H

#include <QRect>
#include <QString>

#include <functional>
#include <memory>
#include <vector>

class QImage;
class QObject;

class fzn_screen_feed {
public:
	typedef std::function<void(const QImage &frame)> each_t;
	typedef std::function<void()> stopped_t;

	/* ONE THING THAT CAN BE SHOWN, in words. */
	struct choice {
		QString words;
		bool window;  /* one window, else a whole screen */
		int number;   /* of its kind, as Qt listed them just now */
		QString name; /* the screen's, to know it again by; a window's title, to say */
		QRect at;     /* the screen's place, empty for a window */
		/* THE WINDOW ITSELF, Qt's own word for it: two have one title, and one
		 * has another a moment later. */
		std::shared_ptr<const void> held{};
		/* AND X11's, where no other window has its title: 0 for none known. */
		unsigned x11 = 0;
	};

	/* `owner` parents what Qt makes. `stopped` is told an end not asked for
	 * -- the window closed, the screen locked, no permission -- with the
	 * words in `why()`. */
	fzn_screen_feed(QObject *owner, each_t each, stopped_t stopped);
	~fzn_screen_feed();
	fzn_screen_feed(const fzn_screen_feed &) = delete;
	fzn_screen_feed &operator=(const fzn_screen_feed &) = delete;

	/* WHETHER this device has a screen this build can show. */
	static bool offered();
	/* THE SYSTEM ASKS THE PERSON after `start`, in a window of its own, and
	 * nothing is seen before the yes: Android, and Wayland's portal. */
	static bool asks();
	/* THE HOST'S MANIFEST names Qt's screen capture service,
	 * `org.qtproject.qt.android.multimedia.qffmpeg.QtScreenCaptureService`: Qt's
	 * documentation leaves out `qffmpeg`. Its notification is number 1, so a
	 * host whose own service has 1 loses its own to it, and takes another. */
	static void allow_android(bool allowed);
	/* WHAT CAN BE SHOWN NOW: each screen, then each window. */
	static std::vector<choice> choices();

	/* WHAT LIES OVER A WINDOW IS A HOLE IN IT: on X11, where nothing draws
	 * each window apart. */
	static bool holes();
	/* THE WINDOW MANAGER there is on X11, a number of its own for each that is
	 * started: 0 for none, or none that says. */
	static unsigned manager();

	/* SHOW `what`: true once asked. */
	bool start(const choice &what);
	void stop();
	bool running() const;
	QString why() const;

	/* FOR A TEST: `choices` in place of the device's; frames then come only
	 * by `frame`. An empty list puts the device's back. */
	static void set_test_choices(const std::vector<choice> &choices);
	/* WHETHER THE SCREEN IS LOCKED, in place of the desktop's answer. */
	static void set_test_locked(std::function<bool()> locked);
	static void set_test_holes(bool holes);
	static void set_test_asks(bool asks);
	void frame(const QImage &picture);
	/* THE SECOND'S LOOK at the lock, the timer's, public for a test. */
	void look_at_lock();

private:
	void ask_trinity(const QString &words);
	void window_failed(const QString &words);
	void screen_failed(const QString &words);
	void look_at_window();
	void watch_screens();
	void ended(const QString &why);

	struct impl;
	impl *m;
};

#endif /* FZN_GUI_SCREEN_FEED_H */
