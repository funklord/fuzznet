/*
 * THE FILE CATALOG, as a widget: fuzznet sec 2114, over secs 2049-2104.
 *
 * A STORE CHOSEN -- the one `fuzznet catalog-scan` keeps by default, those
 * the node's watchers and grants name, or any directory of this user's --
 * and its versions listed newest first: the number, when it was made, how
 * many paths it holds, and whether it is kept whole or as what changed since
 * an earlier one. Above them, the watcher's line: whether the node keeps a
 * change journal of the store's tree (sec 2083), so that a scan reads only
 * what moved, and a button that begins or ends it (`catalog/watch/NAME`).
 *
 * A VERSION CHOSEN shows its paths, each with its type, size and when it was
 * modified; two chosen, or one with the one before it, what changed between
 * them; and a version is restored into an empty folder the person chooses,
 * every attribute it records set, what could not be set listed after.
 *
 * NOTHING HERE LOCKS THE WINDOW (the holder's rule, sec 1710): the store is
 * read by this program, not the node -- the catalog is as sensitive as the
 * files, and the node is not asked for it -- in steps from the event loop, a
 * few thousand paths a step; a restore, which the library does in one call,
 * runs on a thread of its own and says how far it is, and Stop ends it where
 * it is.
 *
 * AND BETWEEN THIS USER'S HOSTS, under its own expander (sec 2056): the hosts
 * that may pull a catalog from here, a grant given and taken back, and a
 * host's catalog pulled into a store here, its progress read from the node.
 *
 * Through the typed client on the host's ask callback (`rpc_ask.h`).
 * NO Q_OBJECT AND THEREFORE NO moc.
 */
#ifndef FZN_GUI_CATALOG_VIEW_H
#define FZN_GUI_CATALOG_VIEW_H

#include "notebook_view.h"

#include <QString>
#include <QStringList>
#include <QWidget>

#include <functional>

#include <stddef.h>
#include <stdint.h>

class QBoxLayout;
class QCheckBox;
class QComboBox;
class QLabel;
class QLineEdit;
class QProgressBar;
class QPushButton;
class QTableWidget;
class QTimer;
struct fzn_gui_rpc;
struct fzn_gui_catalog;

class fzn_catalog_view : public QWidget {
public:
	fzn_catalog_view(fzn_notebook_view_ask_t ask, void *ask_ctx, QWidget *parent = nullptr);
	~fzn_catalog_view() override;

	/* A TEST'S SCRIPTED NODE for the binary requests: the typed client's
	 * `binary_answer` takes it; null takes it back. */
	void answer_binary(int (*answer)(void *ctx, const uint8_t *msg, size_t len, uint8_t *reply, size_t reply_cap,
	                                 size_t *reply_len),
	                   void *ctx);
	/* EVERY ACT'S OUTCOME AND EVERY DECISION, for a host's log. */
	void on_log(std::function<void(const QString &line)> log);

	/* The stores, the watcher, the grants and the hosts read afresh, and the
	 * versions of the store chosen read again in steps. Whether the node
	 * answered; the store is read whether it did or not. */
	bool refresh();

	/* WHAT A PERSON DOES, public because a headless test cannot click. */
	void set_store(const QString &dir); /* another store, listed and chosen */
	void choose(int row);               /* one version, by its row */
	void choose_two(int row, int other);
	bool show_paths();   /* of the version chosen */
	bool show_changes(); /* between the two chosen, or the one and the one before it */
	void set_find(const QString &text);
	bool restore_to(const QString &dir);
	void stop(); /* the reading or the restore under way */
	bool watch(); /* begin or end the node's watcher of the store's tree */
	void show_between(bool on); /* the part between this user's devices, as its expander opens */
	bool grant(int host, const QString &root);
	bool take_back(int row);
	bool pull(int host, const QString &root, const QString &into);
	void tick(); /* the pull's timer */

	QStringList stores() const;
	QString store() const;
	QString watcher() const; /* the watcher's line */
	QString watch_text() const;
	QStringList versions() const; /* "N, when, paths, kept" */
	QStringList shown() const;    /* the rows below: paths, changes, or what was not set */
	int visible_rows() const;     /* of those, not hidden by the find */
	QStringList grants() const;
	QStringList hosts() const;
	QString pull_status() const;
	bool busy() const;      /* reading the store, or restoring */
	bool restoring() const;
	QString status() const;

protected:
	void resizeEvent(QResizeEvent *event) override;

private:
	void say(const QString &line);
	void log(const QString &line);
	void read_node();
	void list_versions();
	int step_versions();
	int step_paths();
	int step_changes();
	int poll_restore();
	void end_restore();
	void shown_acts();
	void watcher_line();
	void fill_grants();

	struct fzn_gui_rpc *m_rpc;
	struct fzn_gui_catalog *m_on;
	std::function<void(const QString &line)> m_log;
	QComboBox *m_store;
	QPushButton *m_other, *m_watch, *m_paths, *m_changes, *m_restore, *m_stop;
	QLabel *m_watcher, *m_none, *m_status, *m_pull_status, *m_grants_none;
	QTableWidget *m_versions, *m_rows, *m_grants;
	QLineEdit *m_find, *m_grant_root, *m_pull_root;
	QProgressBar *m_progress;
	QCheckBox *m_between;
	QWidget *m_hosts_box;
	QComboBox *m_grant_host, *m_pull_host;
	QPushButton *m_grant, *m_revoke, *m_pull;
	QBoxLayout *m_acts;
	QTimer *m_pull_timer;
};

#endif /* FZN_GUI_CATALOG_VIEW_H */
