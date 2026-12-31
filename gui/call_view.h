/*
 * Calls, as a widget: fuzznet sec 1142.
 *
 * What fuzzypickles' call bar does, kept by the focused app (inbox 1553Z,
 * item 3): each live call said as a person reads it -- "bob is calling
 * (audio and video)", "Calling bob...", "In a call with bob" -- with Answer
 * and Decline for one ringing here and Hang up for the others; a call
 * begun to a contact, audio or video; and a call that has ended said with
 * why, a missed one as missed (sec 1082, 1090).
 *
 * THE MEDIA IS NOT HERE: capture, codecs, playback, mute and the camera are
 * the host's, over the call's media channel (sec 1113). This is the call's
 * state and the person's say in it.
 *
 * HOW LONG A CALL HERE RINGS, sec 1717: `call/ring` as a control where the
 * calls are (sec 1705), under "More choices" -- the default, said with what
 * it is now, or a time chosen, kept apart as working-practice's config rule
 * asks.
 *
 * EVERY PAST CALL IN ONE LIST, sec 2155, under the live ones: contacts' and
 * groups', missed, made and taken, newest first, or the missed alone -- what a
 * phone's own calls page is. The one chosen is rung back, or its conversation
 * opened by a host that says how. Kept by the node on every device of the user
 * (sec 1255), the newest twenty of each conversation.
 *
 * The host refreshes it when the node says a call changed (`event call`),
 * or on a timer. Through the typed client on the host's ask callback
 * (`rpc_ask.h`). NO Q_OBJECT AND THEREFORE NO moc.
 */
#ifndef FZN_GUI_CALL_VIEW_H
#define FZN_GUI_CALL_VIEW_H

#include "notebook_view.h"

#include <QElapsedTimer>
#include <QString>
#include <QStringList>
#include <QWidget>

#include <functional>
#include <stdint.h>

class QLabel;
class QListWidget;
class QPushButton;
struct fzn_gui_rpc;

class fzn_call_view : public QWidget {
public:
	fzn_call_view(fzn_notebook_view_ask_t ask, void *ask_ctx, QWidget *parent = nullptr);
	~fzn_call_view() override;

	/* Ask which calls live, and say why any seen before has ended. Whether
	 * the node answered the list. */
	bool refresh();

	/* WHAT A PERSON DOES, public because a headless test cannot click. */
	bool call(const QString &contact, bool video);
	bool ring(const QByteArray &who, const QByteArray &key, const QString &name, bool video);
	void select(int row);
	bool answer();
	bool decline();
	bool hang_up();
	/* HOW LONG A CALL RINGS HERE, sec 1717: the choices as shown, the
	 * first following the default; one chosen by its place. Whether the
	 * node took it. */
	QStringList ring_choices() const;
	int ring_chosen() const;
	bool choose_ring(int choice);
	void read_ring();

	/* THE PAST CALLS, sec 2155: read again (`refresh` does it once a call has
	 * begun or ended, and else each half minute); the missed alone, or all;
	 * more of the older ones; one chosen by its row, rung back as it was
	 * rung, sound or picture; and its conversation opened, `bob` or
	 * `@Cabin`, through the host. */
	bool refresh_past();
	void set_missed_only(bool on);
	bool older();
	void select_past(int row);
	bool call_back();
	bool open_conversation();
	void on_open(std::function<void(const QString &conversation)> open);
	/* Now for what is said of when, in place of this machine's clock. */
	void set_now(uint32_t now) { m_now = now; }
	QStringList past() const;

	/* WHAT IS ON SCREEN: each live call as said, and the status line. */
	QStringList calls() const;
	QString status() const;

	/* A PERSON'S PICTURE CHANGED: a host subscribed to fuzznetd's events calls this on
	 * `event picture WHOSE`; without it the view looks again as it refreshes, at most each
	 * half minute. The pictures are asked for in binary, which a test answers. */
	void picture_event(const QString &whose);
	void answer_binary(int (*answer)(void *ctx, const uint8_t *msg, size_t len, uint8_t *reply, size_t reply_cap,
	                                 size_t *reply_len),
	                   void *ctx);

private:
	bool respond(const char *what, int state);

	struct fzn_gui_rpc *m_rpc;
	class fzn_faces *m_faces;
	void draw_faces();
	struct seen;
	seen *m_seen; /* the calls listed last time, to tell an ending */

	QWidget *m_past_part;
	QListWidget *m_past;
	class QCheckBox *m_missed;
	QPushButton *m_back, *m_open, *m_older;
	QLabel *m_none;
	struct past_calls;
	past_calls *m_held;
	std::function<void(const QString &)> m_on_open;
	QElapsedTimer m_past_age;
	uint32_t m_now = 0;
	void draw_past();

	QListWidget *m_list;
	QPushButton *m_answer;
	QPushButton *m_decline;
	QPushButton *m_hang_up;
	QLabel *m_status;
	class QCheckBox *m_more;
	QWidget *m_choices;
	QWidget *m_call_row;
	class fzn_combo_box *m_ring;
	bool m_ring_reading = false;
	int m_ring_is = -1; /* the choice the node last said */
};

#endif /* FZN_GUI_CALL_VIEW_H */
