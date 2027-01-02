/*
 * The files this user's hosts and contacts have catalogued, as a widget:
 * fuzznet sec 1131.
 *
 * Each file the catalogue names -- its name, kind, size and length, and
 * where it is: here, on how many other hosts, or nowhere this host can see.
 * "Here" is this host's own bytes, never its published claim (the client's
 * rule since 2026-11-10: a claim is a claim). A person asks for a file not
 * held here; it arrives in the background from whoever holds it.
 *
 * WHAT A PERSON DOES ON A FILE HERE (sec 1156, fuzzypickles' library page,
 * inbox 20261114T0128Z): play it, through the host's player (`on_play`, the
 * root and its name -- snurra's, which plays a file still arriving); share
 * it with every contact, a contact or a group, and see and take back whom it
 * is shared with; save it to a file; verify its pieces, a broken one
 * dropped to be fetched again; and remove this device's copy.
 *
 * Names and kinds are other hosts' words, shown in caret form (sec 1126).
 *
 * Through the typed client on the host's ask callback (`rpc_ask.h`).
 * NO Q_OBJECT AND THEREFORE NO moc.
 */
#ifndef FZN_GUI_LIBRARY_VIEW_H
#define FZN_GUI_LIBRARY_VIEW_H

#include "notebook_view.h"

#include <QHash>
#include <QString>
#include <QStringList>
#include <QWidget>

#include <functional>

class QComboBox;
class QLabel;
class QLineEdit;
class QPushButton;
class QResizeEvent;
class QTableWidget;
struct fzn_rpc_blob_add_resp;
struct add_job;
struct fzn_gui_rpc;

/* How often a file asked for to be opened is looked at, and how long. */
#define FZN_LIBRARY_OPEN_LOOK_MS 2000
#define FZN_LIBRARY_OPEN_WAIT_S (24 * 3600)

class fzn_library_view : public QWidget {
public:
	fzn_library_view(fzn_notebook_view_ask_t ask, void *ask_ctx, QWidget *parent = nullptr);
	~fzn_library_view() override;

	/* Ask for the library and show it. Whether the node answered. */
	bool refresh();

	/* THE HOST'S PLAYER, given the file's root and name. Play on a file held
	 * nowhere here asks for it first and hands it on at once: the host's
	 * player plays a file still arriving (sec 1493). */
	void on_play(std::function<void(const QByteArray &root, const QString &name)> play);
	/* EVERY LINE THE VIEW SAYS, for a host's log or notice (sec 1493). */
	void on_notice(std::function<void(const QString &line)> told) { m_notice_told = told; }

	/* WHAT A PERSON DOES, public because a headless test cannot click. */
	void select(int row);
	/* THE FILE WITH `root` CHOSEN, sec 1500, as a host opens a search hit:
	 * scrolled to and its detail read. A find or kind hiding it is
	 * cleared first -- the host asked for that file. False where no file
	 * listed has it. */
	bool select_root(const QByteArray &root);
	/* The chosen file's root, 32 bytes, or empty with none chosen. */
	QByteArray chosen_root() const;
	bool fetch();
	bool play();
	/* `to` a contact's name, `@NAME` a group, or empty for every contact. */
	bool share(const QString &to);
	bool unshare(const QString &to);
	/* SAVED, written private (0600): a file whole here through the node,
	 * and the playable part of one still arriving, or any file to a
	 * `content://` target a phone's picker gives, read slice by slice
	 * through the view (sec 1493). */
	bool save_to(const QString &path);
	/* OPENED OR SHARED BY ANOTHER PROGRAM, sec 1991: "Open", and "Share with
	 * an app..." among Share's choices where the host gave a way
	 * (`open_way.h`). The chosen file's copy written private in this view's
	 * folder and handed on; a file not here asked for, and handed on once
	 * whole -- looked after every FZN_LIBRARY_OPEN_LOOK_MS for a day.
	 * `open_landed` looks now; `open_waiting` says whether one waits. */
	bool open_file(int how);
	bool open_landed();
	bool open_waiting() const;
	bool verify();
	bool remove();
	/* CONFIRMED INLINE before they act (sec 1493): the question and its
	 * button on a line under the list, no dialog. `offered` is the
	 * question shown, `confirm` its button. */
	void ask_remove();
	/* EVERY FILE SHOWN by the finder and the kind chosen, sec 2205: got, shared with `to`,
	 * or removed here -- those another device has alone, asked first with how much room it
	 * makes. A file a step, stopped by `stop`. How many of those shown `what` is for. */
	enum all_acts { FZN_LIBRARY_ALL_GET, FZN_LIBRARY_ALL_SHARE, FZN_LIBRARY_ALL_REMOVE };
	int count_all(int what) const;
	void ask_all(int what, const QString &to);
	void ask_share(const QString &to);
	bool chosen_again(const QByteArray &root, const QString &name);
	QString offered() const;
	bool confirm();
	/* FILES ADDED to the library from this machine (sec 1485): each put in
	 * this host's store, private, and catalogued by its name and its kind
	 * as the system names it, which has the node read its tags and hear a
	 * tune. BEGUN, NOT AWAITED (sec 1710): the files are taken in while
	 * the person goes on, how far said, the end said when it comes. How
	 * many were taken on -- 0 when a name is too long for the library, or
	 * other work runs; the Add button asks which. */
	int add_files(const QStringList &paths);
	/* A FOLDER'S FILES and its folders', sec 2205: hidden ones and links left out. */
	int add_folder(const QString &dir);
	/* LONG WORK RUNNING here (sec 1710), and stopping it. */
	bool working() const;
	void stop();
	/* THE CHOSEN FILE'S DETAIL (secs 1493, 1497): which hosts hold it, by
	 * this user's names for them, and how much of it plays here and
	 * whether it is whole. */
	QString detail() const;
	/* NARROW, for a phone (sec 1493): Kind, Size and Length dropped. By the
	 * view's width until the host says, and then the host's from then on
	 * (sec 1506: a resize undid a phone layout's narrow). */
	void set_narrow(bool narrow);
	bool narrow() const { return m_narrow; }

	/* FINDING A FILE, sec 1207: the files whose name or kind holds `text`,
	 * any case, and of the kind chosen -- empty for every kind. Both kept
	 * across a refresh; a kind no file has any more goes back to every
	 * kind. */
	void set_find(const QString &text);
	void set_kind(const QString &kind);
	/* The kinds offered, as the files say them, in order -- after "every
	 * audio kind" and its like, "audio/" and a star, for each family a file has. */
	QStringList kinds() const;

	/* Whom the chosen file is shared with, as said: "every contact", a
	 * contact's name, `@NAME`. */
	QStringList shares() const;

	/* WHAT IS ON SCREEN: each file shown as its cells joined by " | ", and
	 * the status line. */
	QStringList rows() const;
	QString status() const;

protected:
	void resizeEvent(QResizeEvent *event) override;

private:
	/* THE LONG WORK, sec 1710: one job at a time, its Stop beside the status. */
	class fzn_long_work *m_work = nullptr;
	class fzn_fetch_watch *m_fetching = nullptr;
	class fzn_metered_line *m_waits;
	QString m_fetching_said;
	QPushButton *m_all = nullptr;
	bool is_one_of(int row, int what) const;
	/* The files shown that `what` is for, by root; and `what` done to those of `roots`. */
	QList<QByteArray> roots_of_all(int what) const;
	bool can_be(int row, int what) const;
	bool silent_elsewhere(const uint8_t *root, QHash<QByteArray, long long> *heard);
	bool all(int what, const QString &to, const QList<QByteArray> &roots);
	void add_receivers(class QMenu *menu);
	void choose_all();
	class QPushButton *m_stop = nullptr;
	add_job *m_adding = nullptr;
	int add_step();
	void add_cancelled();
	void say(const QString &line);
	bool save_slices(const QByteArray &root, const QString &path);
	bool save_whole(const QByteArray &root, const QString &path, const QString &name, int how);
	bool open_copy(const QByteArray &root, const QString &name, int how);
	bool refused_open(const QByteArray &root, const QString &path, const QString &name);
	void hand_on(const QByteArray &root, int how, const QString &path, const QString &name);
	class QTemporaryDir *m_copies = nullptr;
	class QTimer *m_open_look = nullptr;
	QPushButton *m_open = nullptr;
	QByteArray m_open_root;
	QString m_open_name;
	int m_open_how = 0;
	qint64 m_open_at = 0;
	void read_detail();
	QString chosen_name() const;
	void read_shares();
	void apply_filter(const QList<int> *only = nullptr);
	/* THE ROWS AS THEY WERE READ, sec 2206: a refresh changes those that
	 * have, and adds up again nothing. */
	QHash<QByteArray, int> m_row_of;
	QHash<QString, int> m_kinds;
	size_t m_alone = 0, m_nowhere = 0;
	int m_shown = 0, m_groups = -1;
	void fill_kinds();
	/* WHICH DEVICE ALONE HAS A FILE, sec 2215: by root, the first bytes of its key in hex; how
	 * many each has, their names, and the order they are offered in. */
	void read_sole(const QString &chosen);
	QHash<QByteArray, QByteArray> m_sole;
	QHash<QByteArray, int> m_sole_files;
	QHash<QByteArray, QString> m_sole_names;
	QList<QByteArray> m_sole_order;
	uint64_t m_groups_at = 0;
	bool m_second = false, m_refresh_failed = false;
	void set_row(int r, const void *entry, bool counted);

	struct fzn_gui_rpc *m_rpc;
	struct fzn_rpc_since *m_since; /* how far the rows go, sec 2206 */
	std::function<void(const QByteArray &, const QString &)> m_play;
	QStringList m_shares;

	QLineEdit *m_find;
	QComboBox *m_kind;
	QString m_filter_said;
	QString m_safe; /* whether every file is on two devices, sec 2205; "" with one device */
	/* THE LIBRARY'S DUPLICATES, sec 1704: each copy's root to the root of
	 * the copy that trumps its group -- the trump's own to itself -- and
	 * how each group was found. */
	QHash<QByteArray, QByteArray> m_trump_of;
	QHash<QByteArray, QString> m_found_by;
	int read_duplicates(); /* the groups found, -1 where the node does not say */
	/* THE DUPLICATES PAGE, sec 1704, shown in the table's place while
	 * "Duplicates" is the kind chosen. */
	class fzn_duplicates_page *m_duplicates;
	class fzn_space_view *m_space;
	void show_page(QWidget *page);
	/* WHAT THIS DEVICE KEEPS A COPY OF, sec 1473's `library/keep`, as
	 * ticks under one that opens them (sec 1705: a setting a person might
	 * change gets a control where its feature lives). */
	class QVBoxLayout *m_col;
	class QCheckBox *m_keeps;
	QWidget *m_keep_panel;
	class QCheckBox *m_keep[4];
	class QLabel *m_keep_weigh;
	bool m_keep_reading = false;
	bool m_keep_unread = false; /* library.keep not read: the ticks wait, sec 2025 */
	void read_keep();
	void weigh_keep();
	void write_keep(int which);

public:
	/* The keep ticks, for a test: music, video, photos, everything. */
	void tick_keep(int which, bool on);
	bool keeps(int which) const;
	QString keep_weighed() const;

private:

public:
	/* The binary asks answered by a test, as fzn_photo_view's. */
	void answer_binary(int (*answer)(void *ctx, const uint8_t *msg, size_t len, uint8_t *reply, size_t reply_cap,
	                                 size_t *reply_len),
	                   void *ctx);
	/* The duplicates page, for a test and a host that drives it. */
	class fzn_duplicates_page *duplicates_page() const { return m_duplicates; }
	/* What takes space on this device, sec 2301, chosen as the kind "space:". */
	class fzn_space_view *space_page() const { return m_space; }

private:
	QTableWidget *m_table;
	QPushButton *m_play_button;
	QPushButton *m_share;
	QPushButton *m_save;
	QPushButton *m_add;
	QPushButton *m_verify;
	QPushButton *m_remove;
	QPushButton *m_fetch;
	QPushButton *m_refresh;
	QLabel *m_status;
	QLabel *m_detail;
	class fzn_notice_line *m_confirm;
	/* THE FILE LAST CHOSEN, by its root: a question is cleared when another
	 * is chosen, not when a refresh chooses the same again (sec 1734). */
	QByteArray m_chosen_root;
	std::function<void(const QString &)> m_notice_told;
	bool m_narrow = false, m_narrow_pinned = false;
	void lay_narrow(bool narrow);
};

#endif /* FZN_GUI_LIBRARY_VIEW_H */
