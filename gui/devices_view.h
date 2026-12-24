/*
 * Adding a device to this user's hosts, as a widget: fuzznet sec 1122.
 *
 * THE INVITING SIDE of sec 896's one-code join. A person makes a code here
 * -- FZI1: text, shown as text and as a QR to photograph, good for ten
 * minutes -- and the new device takes it. Whether this host's person is
 * asked before a device joins is the host setting invite/confirm, shown and
 * changed here; with it on, each device that holds a code waits, listed by
 * its key, until it is let in or turned away. With it off, whoever holds the
 * code is let in, which the view says beside the switch.
 *
 * AND THE JOINING SIDE, sec 1123: a code from another of this user's hosts
 * typed or pasted here is handed to this node, which goes on asking that
 * host for five minutes. The view asks once a second whether this host now
 * serves under that user (`fzn_rpc_device_joined`), never waiting on the
 * node in between, and says when it has or when five minutes have passed.
 *
 * A CODE MAY BE SCANNED rather than typed, sec 1158: a picture of the other
 * host's QR -- a frame from a camera, or a file -- is read through
 * qr/decode.h and joined with as though typed. Built only where the vendored
 * quirc is (FZN_QR_DECODE_ON); without it the view says it cannot scan.
 * The camera's frames come from gui/camera_feed (sec 1158), stopped once a
 * code is read.
 *
 * OR PUT THERE OVER SSH, sec 1897, where this user has keys to the machine: an invite for
 * each user named there, joined by at a fuzznet program's first start, with nobody to carry
 * a code (`local/deploy.h`). ssh runs beside the event loop, and can be stopped. Offered
 * only where there is an ssh to run. The codes nobody has used yet -- these last a month --
 * are listed, and one of them ended by itself.
 *
 * Through the typed client on the host's ask callback (`rpc_ask.h`), as the
 * contacts and location views are. NO Q_OBJECT AND THEREFORE NO moc.
 */
#ifndef FZN_GUI_DEVICES_VIEW_H
#define FZN_GUI_DEVICES_VIEW_H

#include "notebook_view.h"

#include <QString>
#include <QStringList>
#include <QWidget>

class QCheckBox;
class QImage;
class QLabel;
class QLineEdit;
class QListWidget;
class QPlainTextEdit;
class QPushButton;
class QTimer;
class QProcess;
class fzn_qr_view;
class fzn_camera_feed;
struct fzn_gui_rpc;

class fzn_devices_view : public QWidget {
public:
	fzn_devices_view(fzn_notebook_view_ask_t ask, void *ask_ctx, QWidget *parent = nullptr);
	~fzn_devices_view() override;

	/* Ask whether joining is confirmed and which devices wait, and show
	 * both. Whether the node answered. */
	bool refresh();

	/* WHAT A PERSON DOES, public because a headless test cannot click. */
	bool invite();
	bool set_confirm(bool on);
	void select_waiting(int row);
	bool answer(bool let_in);
	/* JOIN with a code, and the once-a-second look a timer makes, public so
	 * a test can make it without a clock: 1 joined, 0 still asking. */
	bool join(const QString &code);
	int poll_join();
	/* SCAN a frame for a code and join with it: whether a join code was
	 * found and handed over. A frame with no code says nothing, as a camera
	 * hands over many of those; one with another kind of code says so. */
	bool scan_frame(const QImage &frame);
	/* A picture from a file, scanned the same way; one with no code in it
	 * says so, being one picture rather than a stream. */
	bool scan_file(const QString &path);
	/* Whether this build reads codes at all. */
	static bool can_scan();
	/* THE CAMERA started, each frame scanned until a code is joined with
	 * or the person stops it: whether it started, the words why not in the
	 * status line. */
	bool scan_camera();
	void stop_camera();
	bool camera_running() const;

	/* WHAT IS ON SCREEN: the code made, whether a QR of it is drawn, the
	 * switch, each waiting device's key (16 hex), and the status line. */
	/* JOIN BY REQUEST, sec 1288. On this host, `offer` lets a device on
	 * the same network find it for five minutes, and one that asks waits
	 * below. On a new device, `look` asks the network, and `show_found`,
	 * a moment later (a timer, or a test), lists what answered: how many.
	 * `join_found` joins the host in that row by the code it gave. */
	bool offer();
	/* THE OFFER ENDED before its five minutes (sec 1486): the button
	 * offers it while one is open. Whether the node ended it. */
	bool end_offer();
	bool look();
	int show_found();
	bool join_found(int row);
	QStringList found() const;

	/* OVER SSH, sec 1897: `at` USER@MACHINE, `users` others there by sudo, apart by
	 * commas. Whether it began; `deploying` until `deployed` says what became of each.
	 * `stop_deploy` ends it where it is, and the invite under way with it. */
	bool deploy(const QString &at, const QString &users);
	void stop_deploy();
	bool deploying() const;
	QStringList deployed() const;
	static bool can_deploy();
	/* THE CODES NOBODY HAS USED, a line each, and the one in `row` ended. */
	QStringList open_invites() const;
	bool end_invite(int row);

	QString code() const;
	bool code_drawn() const;
	bool confirm() const;
	QStringList waiting() const;
	QString status() const;

private:
	QLabel *m_waiting_head = nullptr;
	void show_waiting(bool any);
	bool refresh_invites();
	void deploy_step();
	void deploy_took(int status);
	void deploy_over();
	struct deploying_t;
	deploying_t *m_deploy = nullptr;
	QLabel *m_open_head = nullptr;
	QListWidget *m_open = nullptr;
	QStringList m_open_ids;
	/* EVERY CODE THE NODE LISTS, waiting ones too, and the one shown here by
	 * its name where that could be told: a code used, ended or run out is
	 * taken off the page, not left looking good (fuzzypickles' walk). */
	QStringList m_listed_ids;
	QString m_shown_id;
	QPushButton *m_end_invite = nullptr;
	QPushButton *m_ssh = nullptr; /* shows the fields below */
	QWidget *m_ssh_fields = nullptr;
	QLineEdit *m_ssh_at = nullptr;
	QLineEdit *m_ssh_users = nullptr;
	QPushButton *m_ssh_go = nullptr;
	QLabel *m_ssh_said = nullptr;
	QStringList m_deployed;
	struct fzn_gui_rpc *m_rpc;
	struct keys;
	keys *m_keys; /* each waiting device's full key */

	QPlainTextEdit *m_code; /* read-only, wrapping anywhere: a code has no spaces */
	fzn_qr_view *m_qr;
	QPushButton *m_invite;
	QCheckBox *m_confirm;
	QLabel *m_confirm_note;
	QListWidget *m_waiting;
	QPushButton *m_let_in;
	QPushButton *m_turn_away;
	QPushButton *m_refresh;
	QLineEdit *m_join_code;
	QPushButton *m_join;
	QPushButton *m_scan_file;
	QPushButton *m_scan_camera;
	QPushButton *m_offer;
	bool m_offering = false;
	class QTimer *m_offer_timer;
	QPushButton *m_look;
	QListWidget *m_found;
	QStringList m_found_codes;
	QPushButton *m_join_found;
	QTimer *m_look_timer;
	fzn_camera_feed *m_camera;
	class fzn_qr_frame_reader *m_reader; /* kept across frames (sec 1559) */
	QTimer *m_join_timer;
	int m_join_looks; /* looks left before the node's five minutes are up */
	QLabel *m_status;
};

#endif /* FZN_GUI_DEVICES_VIEW_H */
