/*
 * THE MAIL, as a widget: fuzznet sec 1653, over `list mail`.
 *
 * Every mail, in whichever folder it is, newest first: each row its date
 * in local time, its sender's name -- or address, where it gives no name
 * -- and its subject. A filter keeps the rows whose sender or subject
 * holds what is typed, case aside. Opening a row hands its note's id to
 * the host, which shows it in the notebook, its attachments there to
 * save.
 *
 * READ AND UNREAD, sec 1693: a row not read is bold, and said so to a
 * screen reader; opening it marks it read, on every host of the user's,
 * and a button marks the chosen row read or unread again. The status line
 * counts what is unread.
 *
 * FLAGGED, sec 1698: a row flagged opens with a flag and is said so; a
 * button flags the chosen row or not. The flag is the note's pin.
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
class QPushButton;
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
	/* Only the rows unread when last asked, sec 1695: a row read while
	 * shown stays until the next refresh, so the mail just opened does not
	 * vanish. */
	void set_unread_only(bool on);
	/* In conversations or not, sec 1662, and asked again. */
	void set_threads(bool on);
	/* WHAT A PERSON DOES, public because a headless test cannot tap: open
	 * the row at `row` of `rows()`; whether it was one. */
	bool open_row(int row);
	/* Mark the row at `row` read or not, sec 1693; whether the node took it. */
	bool mark_row(int row, bool read);
	/* Whether the row at `row` is unread, as drawn. */
	bool row_unread(int row) const;
	/* Flag the row at `row` or not, sec 1698 -- its note pinned; whether
	 * the node took it. */
	bool flag_row(int row, bool flagged);
	bool row_flagged(int row) const;

	/* WHAT IS ON SCREEN: each row shown, `DATE  FROM  SUBJECT`, and the
	 * status line. */
	QStringList rows() const;
	QString status() const;

private:
	struct fzn_gui_rpc *m_rpc;
	std::function<void(const QString &)> m_open;

	QLineEdit *m_filter;
	QCheckBox *m_threads;
	QCheckBox *m_unread_only;
	QListWidget *m_list;
	QPushButton *m_mark, *m_flag;
	QLabel *m_status;
	size_t m_unread, m_shown, m_total;
	void show_row_read(int row, bool read);
	void show_row(int row);
	void say_unread();
	void current_changed();
};

#endif /* FZN_GUI_MAIL_VIEW_H */
