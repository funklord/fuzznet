/*
 * A MACHINE OUT OF ONE'S OWN DEVICES, as a widget: fuzznet sec 1883. A server that belongs to
 * the house and not to somebody's pocket holds, as one of their devices, every note and
 * message of theirs. Moved out it holds none, and is theirs to manage from here as before.
 *
 * ONE MACHINE CHOSEN, and one button that says what it does next: looks whether this device
 * has everything that is there, bringing what it lacks; then moves the machine out. One that
 * has left is taken back, or lets go of what it kept, which is the only act here with no way
 * back and is asked twice.
 *
 * NOTHING HERE WAITS: a step a second, by a timer, as it may take as long as fetching files
 * does. Leaving the page goes on with it; closing the program stops it where it can be begun
 * again, or, once the machine is gone, leaves it gone and whole.
 *
 * Through the typed client on the host's ask callback (`rpc_ask.h`).
 * NO Q_OBJECT AND THEREFORE NO moc.
 */
#ifndef FZN_GUI_APART_VIEW_H
#define FZN_GUI_APART_VIEW_H

#include "notebook_view.h"
#include "press_again.h"

#include <QString>
#include <QStringList>
#include <QWidget>

class QComboBox;
class QLabel;
class QPushButton;
class QTimer;
struct fzn_gui_rpc;
struct fzn_gui_apart;

class fzn_apart_view : public QWidget {
public:
	fzn_apart_view(fzn_notebook_view_ask_t ask, void *ask_ctx, QWidget *parent = nullptr);
	~fzn_apart_view() override;

	/* This person's other devices, and the machines they log in at, read afresh. Whether the
	 * node answered. Nothing is read while a machine is on its way. */
	bool refresh();

	/* WHAT A PERSON DOES, public because a headless test cannot click. `beside` an entry of
	 * `places`, 0 for a place of its own. */
	void choose(int machine);
	void set_beside(int place);
	bool next();	 /* the one button: look, and then move it out */
	bool take_back();
	bool let_go();	 /* twice, the first saying what the second does */
	void tick();	 /* the timer's */

	QStringList machines() const;
	QStringList places() const;
	QString next_text() const; /* "" where there is nothing to press */
	bool has_left() const;	   /* the one chosen, and what it kept is there still */
	bool busy() const;
	QString status() const;

private:
	void shown();
	void look();

	struct fzn_gui_rpc *m_rpc;
	struct fzn_gui_apart *m_on;
	QTimer *m_timer;
	QComboBox *m_machine, *m_beside;
	QPushButton *m_next, *m_back, *m_end;
	QLabel *m_none, *m_status;
	fzn_press_again m_again;
};

#endif /* FZN_GUI_APART_VIEW_H */
