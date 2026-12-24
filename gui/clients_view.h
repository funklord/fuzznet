/*
 * THE APPS THAT USE THIS DEVICE, as a widget: fuzznet sec 1928. An app let in here, a client,
 * holds nothing of its person's and calls what the list beside it names, and nothing more:
 * this device is what holds it to that, so it works only while this device is on.
 *
 * LETTING ONE IN takes the app's code, which it shows, and its list, a file beside the
 * program, read and said in words before anything is done; what comes back is the card the app
 * is to be given. Each app let in is listed with what it may do, and is let go from here.
 *
 * Through the typed client on the host's ask callback (`rpc_ask.h`).
 * NO Q_OBJECT AND THEREFORE NO moc.
 */
#ifndef FZN_GUI_CLIENTS_VIEW_H
#define FZN_GUI_CLIENTS_VIEW_H

#include "notebook_view.h"

#include <QString>
#include <QStringList>
#include <QWidget>

class QLabel;
class QLineEdit;
class QListWidget;
class QPushButton;
struct fzn_gui_rpc;

class fzn_clients_view : public QWidget {
public:
	fzn_clients_view(fzn_notebook_view_ask_t ask, void *ask_ctx, QWidget *parent = nullptr);
	~fzn_clients_view() override;

	/* The apps let in here, read afresh. Whether the node answered. */
	bool refresh();

	/* WHAT A PERSON DOES, public because a headless test cannot click. A list chosen is read at
	 * once and what it asks for said; `let_in` then does it. `let_go` twice, the first saying
	 * what the second does. */
	void set_code(const QString &code);
	void set_list_file(const QString &path);
	bool let_in();
	/* THE CARD GIVEN, sec 2028: it stays on the screen until the person says so, and
	 * nothing else let in puts it out. */
	void card_given();
	void choose(int app);
	bool let_go();

	QStringList apps() const;   /* each as said: the name, and what it may do */
	QString asks() const;	    /* what the list chosen asks for, in words; "" for none read */
	QString card() const;	    /* the card the last app let in is to be given */
	QString status() const;

private:
	void read_list();

	struct fzn_gui_rpc *m_rpc;
	QListWidget *m_apps;
	QLineEdit *m_code, *m_list, *m_card;
	QPushButton *m_choose, *m_let_in, *m_let_go, *m_card_given;
	QLabel *m_none, *m_asks, *m_status;
	QStringList m_keys;
	QString m_list_text;
};

#endif /* FZN_GUI_CLIENTS_VIEW_H */
