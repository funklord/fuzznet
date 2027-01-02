/*
 * One line for the call that matters, over every page: fuzznet sec 1238.
 *
 * fuzzypickles' 1900Z item 6 and 2000Z item 5 (secs 1224, 1230): a call
 * rings while a person is anywhere in the app, and a list with buttons is
 * a page nobody goes to find. So this is a bar a host puts above every
 * page -- hidden while there is no call -- saying the call that matters
 * most: one ringing here, then one up, then one ringing out. Ringing here
 * it offers Answer and Decline; up, how long it has run, Mute, the camera
 * for a video call, and Hang up; ringing out, Hang up.
 *
 * AND IT CARRIES THE CALL: once one is up, its sound (`call_audio`) and,
 * given the node's socket, its picture (`call_video`) -- so a host no
 * longer opens the media itself (sec 1234). A call that ends is said as a
 * person would for a few seconds -- "Call with bob ended, 0:42.", "Missed
 * call from bob." -- and the bar goes.
 *
 * AND THIS DEVICE'S SCREEN SHOWN, sec 2182, where it has one that can be: one
 * button asks which screen or window, each time, and nothing remembers the
 * answer. While it is shown a red line says so, to whom and what, with one
 * button to stop it -- in the bar, and in a strip of its own above every other
 * window, as the bar is then behind what is shown. It ends by itself with the
 * call, when another call is answered, when the phone takes a call of its own,
 * with the screen's lock, and as the camera is turned on. The other end's
 * screen stands in the bar where its picture was, to be looked at closer, or
 * in a window of its own.
 *
 * A CALL OF SEVERAL SAYS WHO IS IN IT, sec 2350: each with their face or camera and how they
 * are, and who is rung or not in it (call_people.h). Hang up is Leave there, as the call goes
 * on for the others; whoever rang it also has End for everyone, and can bring somebody in. And
 * a call that goes on without this person -- dropped out of, missed -- is offered with Join
 * while there is no other, unless they turned it down or left it here.
 *
 * The host refreshes it when the node says a call changed (`event call`)
 * or on a timer. Through the typed client on the host's ask callback.
 * NO Q_OBJECT AND THEREFORE NO moc.
 */
#ifndef FZN_GUI_CALL_BAR_H
#define FZN_GUI_CALL_BAR_H

#include "notebook_view.h"
#include "press_again.h"
#include "screen_feed.h"

#include <QHash>
#include <QImage>
#include <QString>
#include <QStringList>
#include <QWidget>

#include <functional>
#include <vector>

#include <stdint.h>

class QLabel;
class QPushButton;
class fzn_call_audio;
class fzn_call_video;
class fzn_screen_view;
struct fzn_gui_rpc;

/* How long a call's ending stays said before the bar goes. */
#define FZN_CALL_BAR_ENDED_S 5u
/* AND FOR HOW LONG that a call goes on through another device. */
#define FZN_CALL_BAR_MOVED_S 8u
/* A PICTURE THAT STOPPED is blanked after this long without another, not
 * left standing as though live (fuzzypickles, seen on two emulators). */
#define FZN_CALL_BAR_STILL_MS 1500
/* How long somebody found to be no contact is taken to be none, in seconds. */
#define FZN_CALL_BAR_UNNAMED_S 15u

/* HOW OFTEN who speaks, and their pictures, are drawn again in a call of several. */
#define FZN_CALL_BAR_PEOPLE_MS 250

/* NOBODY HAVING SAID they see the screen for this long, the person is told that
 * the other end may have a program from before, which shows it small; and why
 * it stopped by itself stays said this long. */
#define FZN_CALL_BAR_UNSEEN_S 5u
#define FZN_CALL_BAR_UNSHOWN_S 20u

class fzn_call_bar : public QWidget {
public:
	/* `node_socket`, where the node answers, opens a call's picture; empty
	 * carries its sound alone. */
	fzn_call_bar(fzn_notebook_view_ask_t ask, void *ask_ctx, const QString &node_socket = QString(),
	             QWidget *parent = nullptr);
	~fzn_call_bar() override;

	/* Ask which calls live, show the one that matters, carry its media
	 * once up, and say an ending. Whether the node answered. A microphone
 * refused is looked at again (sec 2100). */
	bool refresh();
	/* A PERSON'S PICTURE CHANGED, sec 2225: a host subscribed to fuzznetd's events calls this
	 * on `event picture WHOSE`; without it the view looks again as it refreshes, at most each
	 * half minute. The pictures are asked for in binary, which a test answers. */
	void picture_event(const QString &whose);
	void answer_binary(int (*answer)(void *ctx, const uint8_t *msg, size_t len, uint8_t *reply, size_t reply_cap,
	                                 size_t *reply_len),
	                   void *ctx);

	/* RING `who` -- a contact's name, or several joined by commas -- with
	 * `kinds`, FZN_RPC_AUDIO and FZN_RPC_VIDEO (sec 1491): the bar names
	 * whom it rang where the node gives the call no user. Whether the
	 * node took it; the log is told either way. */
	bool ring(const QString &who, unsigned kinds);

	/* WHAT A PERSON DOES, public because a headless test cannot click.
	 * ANSWERED WHILE ANOTHER IS UP, the one up ends, as a phone's "end and
	 * answer" does, and Answer says so; Hang up ends the one up, and leaves a
	 * call of several, which goes on without this user (sec 2350). */
	bool answer();
	bool decline();
	bool hang_up();
	/* A CALL OF SEVERAL, sec 2350: over for everybody, by whoever rang it, whether up or
	 * left here; somebody rung into it, by their user's key; the call that goes on without
	 * this user joined, or offered here no more. */
	bool end_for_all();
	bool bring_in(const QByteArray &user);
	bool join();
	void not_now();
	/* The call offered to be joined, by id, or empty; and who is in the call up. */
	QString going_id() const { return m_going_id; }
	class fzn_call_people *people() const { return m_people_shown; }
	/* The call up, by id, or empty: the one shown, or under a call ringing. */
	QString up_id() const { return m_up_id; }
	void set_muted(bool muted);
	void set_camera(bool on);
	/* THE LOUDSPEAKER OR THE EARPIECE, offered where the device has the
	 * choice -- a phone (sec 2100): a video call starts on the
	 * loudspeaker, a call of sound on the earpiece, as a phone's own do. */
	void set_speaker(bool loud);

	/* THIS DEVICE'S SCREEN, sec 2182: which, asked in a menu; one chosen,
	 * shown to the call up; and shown no more. */
	void ask_screen();
	bool show_screen(const fzn_screen_feed::choice &what);
	void stop_screen();
	bool screen_shown() const;
	/* THE RED LINE while it is, empty otherwise; and the strip above every
	 * other window that says the same, null while there is none. */
	QString screen_said() const;
	QWidget *screen_strip() const { return m_strip; }
	/* THE OTHER END'S SCREEN, null while they show none; and in a window of
	 * its own, or back in the bar. */
	fzn_screen_view *their_screen() const;
	void set_apart(bool apart);
	bool apart() const { return m_window != nullptr; }

	/* WHAT IS SHOWN: the line, and the buttons offered, by their words. */
	QString said() const;
	QStringList buttons() const;
	/* The call shown, by id, or empty. */
	QString shown_id() const { return m_id; }

	/* The media it carries, for a host drawing the picture and for tests. */
	fzn_call_audio *audio() { return m_audio; }
	fzn_call_video *video() { return m_video; }

	/* The clock, seconds since 1970; 0 reads the system's. */
	void set_now(uint32_t utc_s) { m_now = utc_s; }

	/* A CALL RINGING HERE AS A SCREEN, sec 1247, fuzzypickles' walk: a thin
	 * bar is easy to miss. Allowed, the bar grows while a call rings here
	 * -- the caller large, Answer and Decline large beneath -- and the host
	 * is told as ringing starts and stops, to raise the bar over the page
	 * and let it go. */
	void set_screen(bool allowed);
	bool screen() const { return m_screen_on; }
	void on_ringing(std::function<void(bool ringing)> told) { m_ringing_told = told; }
	/* A CALL FROM WHOM DO NOT DISTURB KEEPS QUIET, sec 2288, is shown in the bar and may be
	 * answered there; the host is not told that it rings and it takes no screen. One that is
	 * not answered is told as missed, as any other. */

	/* WHAT A PHONE'S NOTIFICATIONS HANG FROM, sec 1262, fuzzypickles' sec
	 * 285: who the call shown is with and whether it carries video, for a
	 * notice as `on_ringing` starts; and a call that rang here and went
	 * unanswered everywhere, told once as it ends, with who and whether
	 * it was video. */
	QString who() const { return m_who; }
	/* The group whose call is shown, or empty for a call of its own (sec 1984). */
	QString group() const { return m_group; }
	/* Who the call shown rings, in words, where it rings several -- "you
	 * and bo" ringing here, "bo and cy" rung from here -- or empty for a call
	 * of two or a group's (sec 2054). */
	QString others() const { return m_others; }
	bool is_video() const { return (m_kinds & 2) != 0; }
	void on_missed(std::function<void(const QString &who, bool video)> told) { m_missed_told = told; }

	/* A LINE FOR THE HOST'S LOG (sec 1491): a call rung or not, and how
	 * each call ended with the node's reason -- "Missed call from bob:
	 * hung up." -- where the bar itself says it as a person would. */
	void on_log(std::function<void(const QString &line)> told) { m_log_told = told; }

	/* THE TIME UP, said each second, not each refresh (sec 1262): the bar
	 * ticks itself while a call is up; `tick` is that tick, public for a
	 * test. */
	void tick();

	/* THE PICTURES, sec 1262 and 1491: the other end's, on any call up
	 * once one comes, and left blank after FZN_CALL_BAR_STILL_MS without
	 * another; this end's small in its corner while the camera sends. */
	bool picture_shown() const;
	bool own_picture_shown() const;

protected:
	/* A PHONE'S WIDTH, sec 2101: Answer over a call up says what it ends
	 * in a line of its own above the buttons, the button only "Answer";
	 * and the bar's words are a line of their own above them (sec 2111). */
	void resizeEvent(QResizeEvent *event) override;

private:
	uint32_t now() const;
	bool respond(const char *what, int state);
	bool respond_to(const QString &id, const char *what);
	void carry(const QString &id, bool up);
	void stop_media();
	QString why_not() const;
	/* CALLS HUNG UP HERE that the node still holds, by id, with why it did not
	 * end them; a refusal of Answer, Decline or Hang up, said a few seconds
	 * (sec 2028). */
	QHash<QString, QString> m_hung;
	/* THE PEOPLE OF THE CALL UP, sec 2350: the node's rows, asked at each refresh and each second
	 * of a call of several; empty from a node that does not say. */
	std::vector<struct fzn_rpc_call_person> m_people;
	QString m_people_of; /* the call they are of */
	class fzn_call_people *m_people_shown;
	QHash<QByteArray, QString> m_names;
	QHash<QByteArray, quint64> m_unnamed; /* no contact, as of when */
	class QTimer *m_people_ticker;
	void ask_people();
	void show_people();
	QString name_of(const QByteArray &user);
	bool of_several() const;
	bool rang_it() const;
	/* WHOSE DEVICE CARRIES IT, fuzznet sec 2390, where the node says; and that another's took it
	 * over, said for a few seconds. */
	struct carried_by {
		bool known = false, mine = false;
		int rings = 0;
		uint32_t turn = 0;
	} m_carrier;
	QString m_moved;
	uint32_t m_moved_at = 0;
	void ask_carrier();
	bool may_bring() const;
	bool goes_on() const;
	bool let_go(const QString &id);
	void say_people_buttons();
	void ask_bring_in();
	/* A CALL THAT GOES ON WITHOUT THIS USER, offered; those not to be, as they were turned down
	 * or left here; and those left here, whose ending says so. */
	void look_going();
	QString m_going_id, m_going_words;
	bool m_going_here = false, m_going_mine = false;
	QHash<QString, bool> m_not_now, m_left;
	QPushButton *m_bring, *m_end, *m_join, *m_later;
	class QBoxLayout *m_more;
	fzn_press_again m_end_again;
	QString m_refused;
	uint32_t m_refused_at = 0;
	QString up_words(const QString &id) const;
	QString up_news(const QString &id) const;
	void tell(const QStringList &news);
	QStringList m_told; /* what a screen reader was told and still stands */
	QString m_going_told, m_going_said;

	struct fzn_gui_rpc *m_rpc;
	fzn_call_audio *m_audio;
	fzn_call_video *m_video;
	/* WHO IT IS WITH, as a picture: whose, and the words' line it stands in. */
	class fzn_faces *m_faces;
	QByteArray m_whose, m_checked_for; /* and for whom it was asked whether they are checked */
	bool m_checked = false;
	void look_checked();
	QString said_of(const QString &who, const QString &id) const;
	QWidget *m_named = nullptr;
	class QBoxLayout *m_named_row = nullptr;
	QLabel *m_face = nullptr;
	void draw_face();
	uint32_t m_now = 0;
	QString m_id, m_who, m_group, m_others;
	int m_state = 0;
	/* THE CALL UP, where one is, whichever is shown: a second ringing here
	 * is shown over it, and its sound, its time and Mute and Hang up go on
	 * (fuzzypickles' media walk). */
	QString m_up_id;
	/* Whether the call shown has got there: a ring out no end said rings
	 * there is not (sec 1997). */
	bool m_reached = true;
	/* Each call seen, by id: who, its state and when it came up. */
	struct seen {
		QString who;
		int state;
		uint32_t up_at;
		int kinds;
		/* THE GROUP WHOSE CALL IT IS, by this user's name for it, or empty
		 * for a call of its own (sec 1984). */
		QString group;
		/* WHOM IT RINGS, in words, where it rings several (sec 2054). */
		QString others;
		/* RINGING HERE WITHOUT A SOUND, kept quiet as it began (sec 2288). */
		bool hushed;
	};
	QHash<QString, seen> m_seen;
	QString answer_ending(const seen &up) const;
	QString answer_ends(const seen &up) const;
	/* WHAT ANSWER SAYS, at the width now: on a phone's the ending in
	 * `m_ending` above the buttons, at a desktop's on the button. */
	void say_answer();
	/* THE WORDS ON A LINE OF THEIR OWN above the buttons at a phone's
	 * width (sec 2111), beside them at a desktop's. */
	void place_words();
	class QBoxLayout *m_col;
	bool m_phone = false;
	QLabel *m_ending;
	/* Whom this window rang, by call; the calls whose camera was turned
	 * on once already, as video calls start with it. */
	QHash<QString, QString> m_rung;
	QHash<QString, bool> m_camera_begun;
	/* THE CALL THE CAMERA WAS TURNED ON FOR (sec 2113): another call is
	 * not sent this one's picture unasked. */
	QString m_camera_call;
	/* AND THE CALL THAT WAS MUTED (sec 2229). */
	QString m_mute_call;
	/* THE CALL WHOSE SPEAKER WAS CHOSEN FOR IT, once, as it came up. */
	QString m_speaker_begun;
	std::function<void(const QString &)> m_log_told;
	QImage m_remote, m_own;
	void show_pictures();
	void log(const QString &line);
	int m_kinds = 0;
	std::function<void(const QString &, bool)> m_missed_told;
	class QTimer *m_ticker;
	QLabel *m_picture;
	/* THIS SCREEN: which was chosen, for which call, when, and why it is
	 * shown no more where nobody here stopped it. */
	void screen_ended();
	void say_screen();
	void place_strip(const QString &line);
	void say_shown_row();
	void show_theirs();
	QWidget *m_shown_row;
	QLabel *m_shown;
	QPushButton *m_screen, *m_unshow, *m_apart;
	QWidget *m_strip = nullptr;
	QLabel *m_strip_said = nullptr;
	QString m_screen_what, m_screen_call, m_unshown;
	QString m_strip_name; /* the screen shown, by its name; empty for a window */
	unsigned m_strip_manager = 0; /* the one it was made under */
	QRect m_strip_on;     /* where the screen the strip is on was */
	/* THE SYSTEM ASKS THE PERSON and nothing is seen yet; and the camera was on until then,
	 * and is on again where the answer is no. */
	bool m_screen_waits = false, m_screen_camera = false;
	void screen_refused();
	uint32_t m_screen_at = 0, m_unshown_at = 0, m_undrawn = 0;
	QString m_undrawn_in; /* the call that was said of */
	fzn_screen_view *m_theirs;
	QWidget *m_window = nullptr;
	bool m_theirs_shown = false;
	void say_shown();
	QString m_ended;
	uint32_t m_ended_at = 0;
	QLabel *m_said;
	QPushButton *m_answer, *m_decline, *m_mute, *m_speaker, *m_camera, *m_hang_up;
	class QBoxLayout *m_row;
	bool m_screen_allowed = false, m_screen_on = false, m_ringing = false, m_heard = false;
	std::function<void(bool)> m_ringing_told;
	void as_screen(bool on);
};

#endif /* FZN_GUI_CALL_BAR_H */
