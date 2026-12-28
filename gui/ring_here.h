/*
 * THIS DEVICE IS LOOKED FOR, sec 2183: another of the same person's devices asked it to ring, so
 * that it is found. Over every page of the window it is given: who asks, one large button that
 * ends it, a small one that lets the one who asks do it no more (sec 2194), and the sound. Hidden while nothing asks. It ends by itself (two minutes, the node's),
 * from the asking device, or by the button.
 *
 * THE NODE RINGS NOTHING. It hands its programs `event ring KEY`, and what the asking device is
 * told is what they say of it: this view tells the node every few seconds that it sounds, or that
 * it is only shown, and where no program does, "nothing there can sound" is said there. So the
 * host calls `refresh` when the node says `event ring`, and once as it starts; while it rings the
 * view asks by itself, once a second.
 *
 * THE SOUND is this view's own, two notes by turns through the device's default output, where Qt
 * Multimedia is built in; or the host's, by `on_sound`: a phone's must go by the alarm's stream,
 * which Qt cannot name, to be heard on a phone put on silent.
 *
 * Through the typed client on the host's ask callback. NO Q_OBJECT AND THEREFORE NO moc.
 */
#ifndef FZN_GUI_RING_HERE_H
#define FZN_GUI_RING_HERE_H

#include "notebook_view.h"

#include <QElapsedTimer>
#include <QHash>
#include <QList>
#include <QPointer>
#include <QString>
#include <QStringList>
#include <QWidget>

#include <functional>

class QLabel;
class QScrollArea;
class QSpacerItem;
class QPushButton;
class QTimer;
class QVBoxLayout;
class QIODevice;
struct fzn_gui_rpc;

class fzn_ring_here : public QWidget {
public:
	/* `over`, the window's page area: covered whole while it rings, whatever its size becomes. */
	fzn_ring_here(fzn_notebook_view_ask_t ask, void *ask_ctx, QWidget *over = nullptr);
	~fzn_ring_here() override;

	/* Ask what makes this device ring, and show it or go. Whether the node answered. */
	bool refresh();
	/* WHAT THE BUTTON DOES: the sound ends at once, and the ring at the node; whether it took it. */
	bool end();
	/* WHAT THE SMALL ONES DO: no more from `key`, whose ring ends, until it is let again in the
	 * list of one's devices. Another that asks rings on. */
	bool no_more(const QString &key);

	/* THE HOST'S OWN SOUND: called with true as it begins and answering whether it is heard, and
	 * with false as it ends. */
	void on_sound(std::function<bool(bool on)> sound) { m_sound = sound; }
	/* TOLD as it begins and ends, for a notice over other programs and a screen turned on. */
	void on_ringing(std::function<void(bool ringing, const QString &who)> told) { m_told = told; }
	/* A LINE FOR THE HOST'S LOG. */
	void on_log(std::function<void(const QString &line)> log) { m_log = log; }

	bool ringing() const { return m_ringing; }
	bool sounding() const { return m_sounding; }
	/* Who asks, as shown; empty for nothing. */
	QString who() const { return m_who; }
	QString said() const;
	QSize minimumSizeHint() const override;

protected:
	bool eventFilter(QObject *watched, QEvent *event) override;
	/* TAB STAYS AMONG ITS OWN BUTTONS: the page under it is not seen, and is worked by nobody. */
	bool focusNextPrevChild(bool next) override;
	void resizeEvent(QResizeEvent *event) override;

private:
	void begin(const QString &who);
	void finish();
	void sound(bool on);
	void cover();
	void offer(const QStringList &keys, const QStringList &names);
	void cover_again();
	void fit();
	void note(const QString &line);

	struct fzn_gui_rpc *m_rpc;
	std::function<bool(bool)> m_sound;
	std::function<void(bool, const QString &)> m_told;
	std::function<void(const QString &)> m_log;
	QLabel *m_title, *m_words, *m_after;
	QPushButton *m_end;
	QScrollArea *m_scroll;
	QWidget *m_page;
	QVBoxLayout *m_nos;
	QSpacerItem *m_apart;
	QStringList m_offered;
	QList<QPushButton *> m_no;
	QTimer *m_tick;
	QObject *m_sink = nullptr;
	QIODevice *m_notes = nullptr;
	bool m_ringing = false, m_sounding = false, m_begun = false;
	/* THE KEYS of somebody typing as it began: none is taken until they pause. */
	bool m_keys_wait = false;
	QElapsedTimer m_key_last;
	QPointer<QWidget> m_was; /* what had the focus */
	QString m_who, m_why;
	unsigned m_left = 0;
	int m_since_said = 0;
};

#endif /* FZN_GUI_RING_HERE_H */
