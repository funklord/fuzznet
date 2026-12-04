/*
 * THE ADDRESS BOOK, as a widget: fuzznet sec 1646, over `list people`.
 *
 * Every address-book entry, in whichever folder it is, by name: each row
 * its name, then its email and its phone where it has them -- the
 * preferred one, or else the first. A filter keeps the rows whose name,
 * email or phone holds what is typed, case aside. Opening a row hands its
 * note's id to the host, which shows it in the notebook to edit; this view
 * edits nothing.
 *
 * Through the typed client on the host's ask callback (`rpc_ask.h`).
 * NO Q_OBJECT AND THEREFORE NO moc.
 */
#ifndef FZN_GUI_PEOPLE_VIEW_H
#define FZN_GUI_PEOPLE_VIEW_H

#include "notebook_view.h"

#include <QString>
#include <QStringList>
#include <QWidget>

#include <functional>

class QLabel;
class QPushButton;
class QLineEdit;
class QListWidget;
struct fzn_gui_rpc;

class fzn_people_view : public QWidget {
public:
	fzn_people_view(fzn_notebook_view_ask_t ask, void *ask_ctx, QWidget *parent = nullptr);
	~fzn_people_view() override;

	/* The host's: a row opened, by its note's id. */
	void set_open(std::function<void(const QString &id)> open) { m_open = std::move(open); }

	/* Ask again; whether the node answered. */
	bool refresh();
	/* Keep only the rows holding `text`; empty keeps every row. */
	void filter(const QString &text);
	/* WHAT A PERSON DOES, public because a headless test cannot
	 * double-click: open the row at `row` of `rows()`; whether it was one. */
	bool open_row(int row);
	/* MERGE DUPLICATES, sec 1687: each set of entries sharing a name (in
	 * any case and spacing) made one, the first whose name is not all
	 * capitals kept (else the first listed) and the rest trashed by the
	 * node; how many were taken in, or -1 where the node
	 * refused one. Offered only where there are some. */
	int merge_duplicates();

	/* WHAT IS ON SCREEN: each row shown, `NAME  EMAIL  PHONE`, and the
	 * status line. */
	QStringList rows() const;
	QString status() const;

private:
	struct fzn_gui_rpc *m_rpc;
	std::function<void(const QString &)> m_open;

	QLineEdit *m_filter;
	QListWidget *m_list;
	QPushButton *m_merge;
	QLabel *m_status;
};

#endif /* FZN_GUI_PEOPLE_VIEW_H */
