/*
 * THE MAIL, as a widget: fuzznet sec 1653, over `list mail`.
 *
 * Every mail, in whichever folder it is, newest first: each row its date
 * in local time, its sender's name -- or address, where it gives no name
 * -- and its subject. A filter keeps the rows whose sender or subject
 * holds what is typed, case aside. Opening a row hands its note's id to
 * the host, which shows it in the notebook, its attachments there to
 * save; this view changes nothing.
 *
 * Through the typed client on the host's ask callback (`rpc_ask.h`).
 * NO Q_OBJECT AND THEREFORE NO moc.
 */
#ifndef FZN_GUI_MAIL_VIEW_H
#define FZN_GUI_MAIL_VIEW_H

#include "notebook_view.h"

#include <QString>
#include <QStringList>
#include <QWidget>

#include <functional>

class QCheckBox;
class QLabel;
class QLineEdit;
class QListWidget;
struct fzn_gui_rpc;

class fzn_mail_view : public QWidget {
public:
	fzn_mail_view(fzn_notebook_view_ask_t ask, void *ask_ctx, QWidget *parent = nullptr);
	~fzn_mail_view() override;

	/* The host's: a row opened, by its note's id. */
	void set_open(std::function<void(const QString &id)> open) { m_open = std::move(open); }

	/* Ask again; whether the node answered. */
	bool refresh();
	/* Keep only the rows holding `text`; empty keeps every row. */
	void filter(const QString &text);
	/* In conversations or not, sec 1662, and asked again. */
	void set_threads(bool on);
	/* WHAT A PERSON DOES, public because a headless test cannot tap: open
	 * the row at `row` of `rows()`; whether it was one. */
	bool open_row(int row);

	/* WHAT IS ON SCREEN: each row shown, `DATE  FROM  SUBJECT`, and the
	 * status line. */
	QStringList rows() const;
	QString status() const;

private:
	struct fzn_gui_rpc *m_rpc;
	std::function<void(const QString &)> m_open;

	QLineEdit *m_filter;
	QCheckBox *m_threads;
	QListWidget *m_list;
	QLabel *m_status;
};

#endif /* FZN_GUI_MAIL_VIEW_H */
