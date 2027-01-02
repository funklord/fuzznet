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
 * SOMEBODY WITH CERTIFICATES has a device for each, shown beneath once they
 * are chosen: a phone lost is taken away alone, and its owner's other
 * devices go on (sec 1737 stage 4). Making one is the program's whose
 * network it is. Removing anything is asked for twice (press_again.h).
 *
 * Through the typed client on the host's ask callback (`rpc_ask.h`).
 * NO Q_OBJECT AND THEREFORE NO moc.
 */
#ifndef FZN_GUI_LOGINS_VIEW_H
#define FZN_GUI_LOGINS_VIEW_H

#include "notebook_view.h"
#include "press_again.h"

#include <QString>
#include <QStringList>
#include <QVector>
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
	/* A PASSWORD MADE, sec 1841, into its field and shown, to be written down or
	 * told: twenty letters and digits drawn by the system, which nobody guesses. */
	QString make_password();
	bool remove();
	/* Row `row` of the chosen login's devices, and taking it away. */
	void choose_device(int row);
	bool remove_device();
	bool try_login();
	/* OLDER DEVICES let in here, or no longer, sec 1753: the first press
	 * says what that keeps, and the second does it. */
	bool turn_older();
	/* Row `row` of the devices, and letting it check passwords too. */
	void choose_checker(int row);
	bool let_check();

	/* WHAT IS ON SCREEN: each login as "WHO -- ATTRIBUTES" (or WHO alone),
	 * and the status line. */
	QStringList rows() const;
	QString status() const;
	/* The chosen login's devices as shown; empty where it has none. */
	QStringList devices() const;
	/* WHO CHECKS THE PASSWORDS, sec 1754: each of this user's devices as
	 * shown, and the warning where only one does. */
	QStringList checkers() const;
	QString checkers_note() const;
	/* Whether older devices are let in here, as the button says. */
	bool older() const { return m_older_taken; }
	/* The principal the "Who" field names, as it would be saved. */
	QString who() const;

private:
	struct certificate {
		QString principal, label;
		QByteArray sha256;
	};
	void show_devices();
	void show_checkers(const QByteArray &audience);

	struct fzn_gui_rpc *m_rpc;
	QVector<certificate> m_certificates;
	fzn_press_again m_again;
	/* The login whose fields are filled: whose devices are shown. */
	QString m_chosen;
	QWidget *m_devices_box;
	QListWidget *m_devices;
	QPushButton *m_device_remove;

	QLineEdit *m_audience;
	QListWidget *m_list;
	QLineEdit *m_who;
	QLineEdit *m_attributes;
	QString m_attributes_given; /* as the field was filled: what it says past that was typed */
	QLineEdit *m_password;
	QPushButton *m_make;
	QPushButton *m_save;
	QPushButton *m_remove;
	QPushButton *m_try;
	QPushButton *m_refresh;
	QPushButton *m_older;
	QWidget *m_checks_box;
	QListWidget *m_checks;
	QLabel *m_checks_note;
	QPushButton *m_let_check;
	bool m_older_taken = false;
	QLabel *m_status;
};

#endif /* FZN_GUI_LOGINS_VIEW_H */
