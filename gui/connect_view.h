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
 * any setting of it. NO Q_OBJECT AND THEREFORE NO moc.
 */
#ifndef FZN_GUI_CONNECT_VIEW_H
#define FZN_GUI_CONNECT_VIEW_H

#include "notebook_view.h"

#include <QString>
#include <QWidget>

#include <functional>

class QComboBox;
class QLabel;
class QPushButton;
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

	void on_changed(std::function<void()> changed);

	QString status() const;
	bool offers_to_let() const;

private:
	void look();

	fzn_connect_target *m_target;
	QComboBox *m_machines;
	QLabel *m_status;
	QPushButton *m_let;
	bool m_answering = false, m_refused = false;
	std::function<void()> m_changed;
};

#endif /* FZN_GUI_CONNECT_VIEW_H */
