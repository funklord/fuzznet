/*
 * Joining this device to its person's other hosts, as a widget: fuzznet sec 2004.
 *
 * THE JOINING HALF of sec 896's one-code join, on its own: a page for a node
 * that has not joined yet -- a phone whose app has nothing else to show until
 * it is one of its person's hosts (diskcfgd's and netcfgd's phone apps, whose
 * own copies this replaces). Nothing of the inviting side, the ssh deploy or
 * the offers: those are the devices view's (gui/devices_view.h), which holds
 * this widget for its own joining, so there is one copy.
 *
 * A CODE, FZI1:..., made on another of the person's hosts, typed or pasted
 * and handed to this node, which goes on asking that host for fifteen minutes
 * (FZN_INVITE_ASK_FOR_S, sec 1123). The view asks once a second whether this
 * host now serves under another user (`fzn_rpc_device_joined`), never waiting
 * on the node in between, and says when it has, when it has been asking a
 * while, and when the node has stopped asking -- its `get join` idle, or the
 * fifteen minutes past (sec 2042).
 *
 * ASKED OFF THE WINDOW'S THREAD, sec 2042 in the shape of sec 2030: handing
 * the code over and each look run on a thread with a client of its own, and
 * what they found is applied on the window's thread, so a node that waits
 * freezes nothing. `join` and `poll_join` say whether they asked; `busy()`
 * whether anything is still out. On the node's socket
 * (`fzn_notebook_view_socket_ask`) the thread asks the socket itself. A
 * program's own ask is called on the window's thread, each line handed there
 * and waited for, unless the program says with `ask_from_threads` that it is
 * safe on others -- then nothing of the window waits on it. Either way its
 * context outlives the view's threads.
 *
 * ANOTHER KIND OF CODE, sec 2042: `on_code` is offered every code typed or
 * read before the view looks at it -- netcfgd takes its visit codes (FZL1:,
 * sec 1835) there.
 *
 * OR READ BY THE CAMERA, sec 1158, where the build reads codes (the vendored
 * quirc, FZN_QR_DECODE_ON) and has a camera (gui/camera_feed, Qt 6
 * Multimedia, FZN_CAMERA_ON): this widget compiles against neither, so an app
 * built without Multimedia links no camera and asks no CAMERA permission, and
 * the button says so rather than being missing. A picture from a file is read
 * the same way. The camera is the one on the back where there is one, and it
 * stops by itself after a minute with no code (sec 2042).
 *
 * JOINED, the host it serves as and its user's key are read
 * (`fzn_rpc_identity`) and handed to `on_joined`, once, 64 hex digits each:
 * what the app keeps, or opens on.
 *
 * Through the typed client on the host's ask callback (`rpc_ask.h`), as every
 * view is. NO Q_OBJECT AND THEREFORE NO moc: what it tells is a callback.
 */
#ifndef FZN_GUI_PAIR_VIEW_H
#define FZN_GUI_PAIR_VIEW_H

#include "notebook_view.h"

#include <QString>
#include <QWidget>

#include <QByteArray>
#include <QHash>

#include <functional>
#include <memory>

class QImage;
class QLabel;
class QLineEdit;
class QPushButton;
class QTimer;
class fzn_camera_feed;
class fzn_qr_frame_reader;
struct fzn_gui_rpc;

class fzn_pair_view : public QWidget {
public:
	/* `user` is the key the estate serves under, `host` this host's own. */
	typedef std::function<void(const QString &user, const QString &host)> joined_t;
	/* A CODE TYPED OR READ, as text: true where the app took it. */
	typedef std::function<bool(const QByteArray &code)> code_t;

	fzn_pair_view(fzn_notebook_view_ask_t ask, void *ask_ctx, QWidget *parent = nullptr);
	~fzn_pair_view() override;

	/* TOLD ONCE, when a join is seen and the keys are read. */
	void on_joined(joined_t joined);
	/* THE SENTENCE ABOVE THE CODE: what joining is for, in the app's own
	 * words -- "This phone shows the disks of your machines once it is one
	 * of them." A default says it plainly. */
	void set_intro(const QString &words);
	/* WHERE A CODE COMES FROM, in the app's words, said when another kind is
	 * typed or scanned: "Scan %1." -- by default "the code shown under 'Make a
	 * code' on your other host"; netcfgd's comes from `ncfg pair`. Empty puts
	 * the default back. */
	void set_where(const QString &words);
	/* OFFERED FIRST every code typed or read by the camera or from a
	 * picture, before the view looks at it: one the app takes (true) is gone,
	 * the view saying nothing; one it leaves (false) the view goes on with. */
	void on_code(code_t take);
	/* THE PROGRAM'S ASK SAFE TO CALL FROM THE VIEW'S THREADS, more than one
	 * at once: without it, a program's own ask is called on the window's
	 * thread. */
	void ask_from_threads(bool safe);
	/* WHETHER ANYTHING IS BEING ASKED off the window's thread: a test, or a
	 * program that wants what came of a join, waits on it. */
	bool busy() const;

	/* WHAT A PERSON DOES, public because a headless test cannot click. JOIN
	 * with a code: whether it was handed to the node, or taken by `on_code`
	 * -- what the node said of it lands later, in `status`. The
	 * once-a-second look a timer makes: whether a look was asked, what it
	 * found landing later -- `user_key` set and `on_joined` told once joined
	 * (before sec 2042 it returned 1 for joined, and asked on the window's
	 * thread). */
	bool join(const QString &code);
	bool poll_join();
	bool joining() const;
	/* SCAN a frame for a code and join with it: whether a code was found
	 * and handed over or taken. A frame with no code says nothing, as a camera
	 * hands over many of those; one with another kind of code says so. */
	bool scan_frame(const QImage &frame);
	/* WHAT THIS DEVICE IS CALLED, sec 2208: beside the code, so that its other
	 * hosts list it by a name and not by its key. What the system calls it is
	 * offered; what it is called here already is shown instead and left alone.
	 * A program that asks for a name itself hides the field. */
	QString name_text() const;
	void set_name_text(const QString &name);
	void show_name_field(bool on);
	/* A picture from a file, scanned the same way; one with no code in it
	 * says so, being one picture rather than a stream. */
	bool scan_file(const QString &path);
	/* Whether this build reads codes at all, and has a camera to read by. */
	static bool can_scan();
	static bool can_scan_camera();
	/* THE CAMERA started, each frame scanned until a code is joined with,
	 * the person stops it, or a minute passes with no code: whether it
	 * started, the words why not in the status line. */
	bool scan_camera();
	/* HOW LONG IT LOOKS before stopping by itself, in ms; 0 the minute. */
	void set_scan_for(int ms);
	void stop_camera();
	bool camera_running() const;
	/* THE FEED ITSELF, so a test can hand it frames without a camera. */
	fzn_camera_feed *camera() const;

	/* WHAT IS ON SCREEN, and the keys once joined (empty before). */
	QString status() const;
	QString user_key() const;
	QString host_key() const;

protected:
	void showEvent(QShowEvent *event) override;

private:
	struct keys;
	keys *m_keys;
	fzn_notebook_view_ask_t m_ask;
	void *m_ask_ctx;
	joined_t m_joined;
	code_t m_on_code;
	QString m_where;
	QLabel *m_intro;
	QLineEdit *m_code;
	QWidget *m_name_row;
	QLineEdit *m_name;
	bool m_name_on = true, m_name_read = false;
	QPushButton *m_join;
	QPushButton *m_scan_camera;
	QPushButton *m_scan_file;
	QLabel *m_status;
	QTimer *m_join_timer;
	QTimer *m_scan_bound; /* the camera's minute */
	fzn_camera_feed *m_camera;
	fzn_qr_frame_reader *m_reader; /* kept across frames (sec 1559) */
	int m_join_looks = 0; /* looks left before the node's fifteen minutes are up */
	int m_frames = 0;     /* the camera's, since it started */
	void asking(bool on);
	void read_name();
	bool offered(const QByteArray &code);
	void looked();
	void given_up();
	void refused(const QString &why);
	void replaced();
	void seen_joined(const QString &user, const QString &host);

	/* SEC 2042: ASKED OFF THE WINDOW'S THREAD, as sec 2030's machine list. */
	struct job;
	struct life;
	struct hand;
	QHash<QString, std::shared_ptr<job>> m_jobs; /* "begin" and "look", one each */
	std::shared_ptr<life> m_life;
	bool m_ask_threads = false;
	typedef std::function<std::function<void()>(struct fzn_gui_rpc *rpc)> work_fn;
	bool run(const QString &key, work_fn work);
	void landed(const std::shared_ptr<job> &j, const std::function<void()> &land);
	static int window_answer(void *ctx, const char *verb, const char *arg, size_t arg_len, uint8_t *reply,
	                         size_t reply_cap, size_t *reply_len);
};

#endif /* FZN_GUI_PAIR_VIEW_H */
