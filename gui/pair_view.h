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
 * and handed to this node, which goes on asking that host for five minutes
 * (sec 1123). The view asks once a second whether this host now serves under
 * another user (`fzn_rpc_device_joined`), never waiting on the node in
 * between, and says when it has, when it has been asking a while, and when
 * the five minutes have passed.
 *
 * OR READ BY THE CAMERA, sec 1158, where the build reads codes (the vendored
 * quirc, FZN_QR_DECODE_ON) and has a camera (gui/camera_feed, Qt 6
 * Multimedia, FZN_CAMERA_ON): this widget compiles against neither, so an app
 * built without Multimedia links no camera and asks no CAMERA permission, and
 * the button says so rather than being missing. A picture from a file is read
 * the same way.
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

#include <functional>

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

	fzn_pair_view(fzn_notebook_view_ask_t ask, void *ask_ctx, QWidget *parent = nullptr);
	~fzn_pair_view() override;

	/* TOLD ONCE, when a join is seen and the keys are read. */
	void on_joined(joined_t joined);
	/* THE SENTENCE ABOVE THE CODE: what joining is for, in the app's own
	 * words -- "This phone shows the disks of your machines once it is one
	 * of them." A default says it plainly. */
	void set_intro(const QString &words);

	/* WHAT A PERSON DOES, public because a headless test cannot click. JOIN
	 * with a code: whether the node took it. The once-a-second look a timer
	 * makes: 1 joined, 0 still asking or given up, which `status` tells. */
	bool join(const QString &code);
	int poll_join();
	bool joining() const;
	/* SCAN a frame for a code and join with it: whether a join code was
	 * found and handed over. A frame with no code says nothing, as a camera
	 * hands over many of those; one with another kind of code says so. */
	bool scan_frame(const QImage &frame);
	/* A picture from a file, scanned the same way; one with no code in it
	 * says so, being one picture rather than a stream. */
	bool scan_file(const QString &path);
	/* Whether this build reads codes at all, and has a camera to read by. */
	static bool can_scan();
	static bool can_scan_camera();
	/* THE CAMERA started, each frame scanned until a code is joined with
	 * or the person stops it: whether it started, the words why not in the
	 * status line. */
	bool scan_camera();
	void stop_camera();
	bool camera_running() const;
	/* THE FEED ITSELF, so a test can hand it frames without a camera. */
	fzn_camera_feed *camera() const;

	/* WHAT IS ON SCREEN, and the keys once joined (empty before). */
	QString status() const;
	QString user_key() const;
	QString host_key() const;

private:
	struct keys;
	keys *m_keys;
	struct fzn_gui_rpc *m_rpc;
	joined_t m_joined;
	QLabel *m_intro;
	QLineEdit *m_code;
	QPushButton *m_join;
	QPushButton *m_scan_camera;
	QPushButton *m_scan_file;
	QLabel *m_status;
	QTimer *m_join_timer;
	fzn_camera_feed *m_camera;
	fzn_qr_frame_reader *m_reader; /* kept across frames (sec 1559) */
	int m_join_looks = 0; /* looks left before the node's five minutes are up */
	int m_frames = 0;     /* the camera's, since it started */
	void asking(bool on);
};

#endif /* FZN_GUI_PAIR_VIEW_H */
