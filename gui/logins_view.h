/*
 * Who may log in, as a widget: fuzznet sec 1737.
 *
 * The logins this estate keeps for an audience -- `network`, the wifi
 * netcfgd's access points let people on to, or another consumer's word --
 * each a person by their principal and the attributes their consumer gives
 * meaning to (a VLAN, a zone). A login is not membership: someone given
 * one becomes nobody's host, contact or admin, which the view says, since
 * that is the first thing a person adding a guest wants to know.
 *
 * A person chooses a login to change it or take it away, or types a new
 * one: who, what it carries, and a password (kept only as a verifier, so
 * it is never shown back). A name typed without a source is taken as
 * `login:NAME`, the estate's own kind. "Try" asks the node as a login
 * would be asked, so an operator can see why one fails.
 *
 * Through the typed client on the host's ask callback (`rpc_ask.h`).
 * NO Q_OBJECT AND THEREFORE NO moc.
 */
#ifndef FZN_GUI_LOGINS_VIEW_H
#define FZN_GUI_LOGINS_VIEW_H

#include "notebook_view.h"

#include <QString>
#include <QStringList>
#include <QWidget>

class QLabel;
class QLineEdit;
class QListWidget;
class QPushButton;
struct fzn_gui_rpc;

class fzn_logins_view : public QWidget {
public:
	fzn_logins_view(fzn_notebook_view_ask_t ask, void *ask_ctx, QWidget *parent = nullptr);
	~fzn_logins_view() override;

	/* Ask for the audience's logins and show them. Whether the node
	 * answered. */
	bool refresh();

	/* WHAT A PERSON DOES, public because a headless test cannot click. */
	void set_audience(const QString &audience);
	void choose(int row);
	void fill(const QString &who, const QString &attributes, const QString &password);
	bool save();
	bool remove();
	bool try_login();

	/* WHAT IS ON SCREEN: each login as "WHO -- ATTRIBUTES" (or WHO alone),
	 * and the status line. */
	QStringList rows() const;
	QString status() const;
	/* The principal the "Who" field names, as it would be saved. */
	QString who() const;

private:
	struct fzn_gui_rpc *m_rpc;

	QLineEdit *m_audience;
	QListWidget *m_list;
	QLineEdit *m_who;
	QLineEdit *m_attributes;
	QLineEdit *m_password;
	QPushButton *m_save;
	QPushButton *m_remove;
	QPushButton *m_try;
	QPushButton *m_refresh;
	QLabel *m_status;
};

#endif /* FZN_GUI_LOGINS_VIEW_H */
