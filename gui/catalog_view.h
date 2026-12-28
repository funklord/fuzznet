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
 * A VERSION IS MADE FROM HERE too, as `fuzznet catalog-scan` makes it: of the
 * tree the store keeps, or of a folder chosen where it keeps none yet, how
 * far it is said, and Stop leaving the store as it was (sec 2133).
 *
 * A VERSION CHOSEN shows its paths, each with its type, size and when it was
 * modified; two chosen, or one with the one before it, what changed between
 * them; and a version is restored into an empty folder the person chooses,
 * every attribute it records set, what could not be set listed after.
 *
 * A PATH CHOSEN among those shows all that is kept of it (sec 2134), and what
 * it was before where it changed; and is restored alone, a folder with all
 * in it, into a folder chosen, beside what has its name and never over it.
 *
 * NOTHING HERE LOCKS THE WINDOW (the holder's rule, sec 1710): the store is
 * read by this program, not the node -- the catalog is as sensitive as the
 * files, and the node is not asked for it -- in steps from the event loop, a
 * few milliseconds a step; a restore or a scan, which the library does in one
 * call, runs on a thread of its own and says how far it is, and Stop ends it
 * where it is.
 *
 * AND BETWEEN THIS USER'S HOSTS, under its own expander (sec 2056): the hosts
 * that may pull a catalog from here, a grant given and taken back, and a
 * host's catalog pulled into a store here, its progress read from the node,
 * stopped from here, and one already running followed (sec 2135).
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
class QFormLayout;
class QHBoxLayout;
class QLabel;
class QLineEdit;
class QProgressBar;
class QPushButton;
class QTableView;
class QTableWidget;
class QTimer;
class qtkit_wrapping_label;
struct fzn_catalog_row;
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
	 * versions made since read in steps above those listed. What is chosen,
	 * shown or being read stays, so it is called at every poll, as the other
	 * views' is (sec 2149). Whether the node answered; the store is read
	 * whether it did or not. */
	bool refresh();

	/* WHAT A PERSON DOES, public because a headless test cannot click. */
	void set_store(const QString &dir); /* another store, listed and chosen */
	void choose(int row);               /* one version, by its row */
	void choose_two(int row, int other);
	bool show_paths();   /* of the version chosen */
	bool show_changes(); /* between the two chosen, or the one and the one before it */
	void set_find(const QString &text);
	bool restore_to(const QString &dir);
	bool make_version(const QString &tree); /* of `tree`, in the store chosen */
	void choose_path(int row);              /* one of those shown, all kept of it beside */
	void close_detail();
	/* The path chosen made again in the folder `dir`, as it is in the version
	 * shown, or, of one that changed, as it was in the one `before`. */
	bool restore_path_to(const QString &dir, bool before = false);
	void stop(); /* the reading under way, else the restore or the scan */
	bool watch(); /* begin or end the node's watcher of the store's tree */
	void show_between(bool on); /* the part between this user's devices, as its expander opens */
	bool grant(int host, const QString &root);
	bool take_back(int row);
	bool pull(int host, const QString &root, const QString &into);
	bool stop_pull();
	void tick(); /* the pull's timer */

	QStringList stores() const;
	QString store() const;
	QString watcher() const; /* the watcher's line */
	QString watch_text() const;
	QStringList versions() const; /* "N, when, paths, kept" */
	QStringList shown() const;    /* the rows below: paths, changes, or what was not set */
	int visible_rows() const;     /* how many those are, a find's the ones it kept */
	QStringList detail() const;   /* the path chosen, then "fact | value" each */
	QStringList grants() const;
	QStringList hosts() const;
	QString pull_status() const;
	bool busy() const;      /* reading the store, restoring or making a version */
	bool restoring() const;
	bool making() const;
	QString status() const;

protected:
	void resizeEvent(QResizeEvent *event) override;

private:
	void say(const QString &line);
	void log(const QString &line);
	void read_node();
	void list_versions(bool news = false);
	void take_new();
	int step_versions();
	int step_paths();
	int step_changes();
	void begin_work(int job);
	int poll_work();
	void end_work(const QStringList &heads, const QString &name);
	void end_restore();
	void end_scan();
	QString row_words(const fzn_catalog_row &r, int column) const;
	void begin_rows(int mode, const QStringList &heads, const QString &name);
	void look();
	void fold_columns(int wide);
	void show_detail();
	void place_detail();
	bool detail_covers() const;
	void shown_acts();
	void watcher_line();
	void fill_grants();
	int host_chosen(const QComboBox *chooser) const;
	void follow_pull(const QString &host, const QString &root, const QString &into);
	void find_pull();
	void end_pull();

	struct fzn_gui_rpc *m_rpc;
	struct fzn_gui_catalog *m_on;
	std::function<void(const QString &line)> m_log;
	QComboBox *m_store;
	QPushButton *m_other, *m_watch, *m_make, *m_paths, *m_changes, *m_restore, *m_stop;
	QLabel *m_watcher, *m_none, *m_status, *m_pull_status, *m_grants_none;
	QTableWidget *m_versions, *m_grants;
	QTableView *m_rows;
	QWidget *m_detail;
	QPushButton *m_detail_close, *m_detail_restore, *m_detail_was;
	qtkit_wrapping_label *m_detail_name;
	QFormLayout *m_facts;
	QHBoxLayout *m_middle;
	QLineEdit *m_find, *m_grant_root, *m_pull_root;
	QProgressBar *m_progress;
	QCheckBox *m_between;
	QWidget *m_hosts_box;
	QComboBox *m_grant_host, *m_pull_host;
	QPushButton *m_grant, *m_revoke, *m_pull, *m_pull_stop;
	QBoxLayout *m_acts;
	QTimer *m_pull_timer;
};

#endif /* FZN_GUI_CATALOG_VIEW_H */
