/*
 * WHICH MACHINE A WINDOW CONFIGURES, sec 1834: this one, or another of this
 * user's reached through it. The holder, 2026-12-13: "the GUI can ALSO connect
 * to a remote host to configure it". A row over a program's pages: the machine
 * chosen, always named, and how it answers -- answering, silent and refusing
 * told apart, as each is put right somewhere else.
 *
 * WHAT IT HANDS BACK is the ask callback every view here takes: `ask` with
 * `ask_ctx`. A view made on them speaks to whichever machine is chosen, with
 * no code of its own; `on_changed` says when to make its pages read again.
 *
 * A MACHINE THAT TAKES NO CHANGES from the others (`remote/admin`, off as it
 * comes) is offered to be let, by a button: an admin or a root sets it there as
 * any setting of it.
 *
 * AND ONE THAT IS NONE OF THEIRS, sec 1835: "Another machine..." takes what that
 * machine's owner gave -- its code, a name, a password -- and logs in there. A
 * machine logged in at is listed with the others, says whose name it goes by
 * and whether everything or only what was granted may be done, and is left by a
 * button. One they were let in at BEFORE is listed too, sec 1845: chosen, it asks
 * for the password alone, or may be forgotten. A login that ends while a page is
 * on that machine is asked for again in place. NOTHING WAITS IN THE WINDOW for a machine that is off: the node goes
 * on and the view asks it how it went. NO Q_OBJECT AND THEREFORE NO moc.
 */
#ifndef FZN_GUI_CONNECT_VIEW_H
#define FZN_GUI_CONNECT_VIEW_H

#include "notebook_view.h"

#include <QList>
#include <QString>
#include <QStringList>
#include <QWidget>

#include <functional>

class QCheckBox;
class QComboBox;
class QLabel;
class QLineEdit;
class QPushButton;
class QTimer;
struct fzn_connect_target;

class fzn_connect_view : public QWidget {
public:
	/* `ask` reaches this machine's own node. */
	fzn_connect_view(fzn_notebook_view_ask_t ask, void *ask_ctx, QWidget *parent = nullptr);
	~fzn_connect_view() override;

	/* For the pages: good for as long as this view is. */
	static size_t ask(void *ctx, const char *line, char *reply, size_t reply_cap);
	void *ask_ctx() const;

	/* The machines listed afresh, the chosen one kept and asked again. */
	void refresh();
	/* CHOSEN, by its key of 64 hex digits; empty for this machine. Whether it
	 * answered. */
	bool choose(const QString &peer);
	QString chosen() const; /* empty for this machine */
	bool answering() const;
	/* The chosen machine told to take changes from this user's others. */
	bool let_it();

	/* ANOTHER MACHINE CHOSEN, or the same one logged in at again: the pages
	 * read again. A page that keeps what it read -- the settings view's rows,
	 * a value typed over one -- drops it first (`fzn_settings_view::forget`,
	 * sec 2024): the last machine's is not this one's, and kept, its Apply
	 * wrote to this one. */
	void on_changed(std::function<void()> changed);

	/* LOGGING IN at a machine that is none of this user's: begun, and the
	 * answer is `status()`'s once `logging_in()` is over, the machine chosen if
	 * it let them in. `look_in()` is the timer's step, for a test that has no
	 * time. A name with no source is `login:NAME`; no name and no password is
	 * oneself, by this device's key. */
	bool log_in(const QString &code, const QString &who, const QString &password);
	bool logging_in() const;
	void look_in();
	/* AGAIN at one that let them in before, by its key: the form, with who they
	 * are there filled in and no code asked for. And that machine forgotten. */
	bool again(const QString &host, bool asked = true);
	bool forget();
	/* What they call the machine the form is for; kept as it lets them in. */
	void call_it(const QString &name);
	/* Leave the chosen machine, one logged in at. */
	bool leave();
	/* ANOTHER MACHINE BESIDE the chosen one, in its owner's place: a code it makes, which the
	 * new one joins by, to be one more of the same and under the same rules -- none of this
	 * user's devices, and holding nothing of theirs. `beside_code` while it is shown. */
	bool add_beside();
	QString beside_code() const;
	bool offers_beside() const;
	bool asks_for_login() const;
	bool offers_to_leave() const;

	QString status() const;
	bool offers_to_let() const;

private:
	void look();
	void list_before();
	void offer_again();
	QString called(const QString &host, const QString &otherwise) const;
	void show_form(bool shown, const QString &host = QString(), bool asked = true);

	fzn_connect_target *m_target;
	QComboBox *m_machines;
	QLabel *m_status;
	QPushButton *m_let, *m_leave, *m_enter, *m_not, *m_beside;
	QWidget *m_beside_box;
	QLabel *m_beside_note;
	QLineEdit *m_beside_code;
	class fzn_qr_view *m_beside_qr;
	QWidget *m_form;
	QLineEdit *m_code, *m_who, *m_password, *m_name;
	QLabel *m_intro, *m_code_label;
	QPushButton *m_forget;
	struct before {
		QString host, principal, where, name;
	};
	QList<before> m_before; /* where they were let in, as last listed */
	QString m_again;	/* the one the form is for, by its key; empty for a new one */
	QCheckBox *m_myself;
	QLabel *m_answer;
	QTimer *m_waits;
	QString m_entering; /* the machine being logged in at, by its key */
	/* THE FORM IT WAS ASKED FROM, sec 2024: counted at each showing, and what
	 * they called the machine there; the answer is said there only while that
	 * form is the one shown. */
	unsigned m_form_turn = 0, m_entering_turn = 0;
	QString m_entering_name, m_entering_again;
	int m_turns = 0;
	bool m_visiting = false;
	QStringList m_visited; /* the machines logged in at, as last listed */
	bool m_answering = false, m_refused = false;
	std::function<void()> m_changed;
};

#endif /* FZN_GUI_CONNECT_VIEW_H */
