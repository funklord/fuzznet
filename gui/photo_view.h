/*
 * The photographs this user's hosts hold, as a widget: fuzznet sec 1450.
 *
 * Every file the catalogue says is a photograph (sec 1449), by the month
 * it was taken, newest first, then by time; each with when, the camera,
 * its size and where it was taken, and where its bytes are. Those taken at
 * no time said come last, under "When unknown". What a photograph says of
 * itself is read where its bytes are (sec 1447).
 *
 * THUMBNAILS, sec 1455: each photograph held here shows the camera's own
 * thumbnail (EXIF's), read from its first 64 KiB through the play slices,
 * a few at a time on a timer, so opening a library of thousands waits for
 * none of them. One with none of the camera's -- a screenshot, a PNG, an
 * editor's save -- held here and at most 16 MiB is read whole and decoded
 * straight to a thumbnail's size (sec 1461); a larger one shows none.
 *
 * THE ONE CHOSEN IS SHOWN: its bytes read through the library's play
 * slices -- from this host, or arriving from another -- decoded at the
 * preview's size, and turned as the camera's orientation says. Only the
 * chosen one is read, so opening a library of thousands reads none.
 *
 * A PHONE'S VIDEOS, sec 1460, stand among them as a phone's own gallery
 * has them: by when they were taken, their size and length, where; chosen,
 * one is played through the host's player (`on_play`), as music is, and
 * never decoded here.
 *
 * WHEN IT WAS TAKEN, ADJUSTED, sec 1718: a scan, or a camera whose clock
 * was never set, says the wrong time, and a photograph is found by when.
 * "Adjust date" on the one chosen opens its time under the list, as photo
 * libraries' "adjust date and time" does; saved, it is the person's word,
 * which every device lists it by; "Use the file's own" takes it back.
 *
 * Words are other hosts' and other people's, shown in caret form (sec 1126).
 *
 * Through the typed client on the host's ask callback (`rpc_ask.h`).
 * NO Q_OBJECT AND THEREFORE NO moc.
 */
#ifndef FZN_GUI_PHOTO_VIEW_H
#define FZN_GUI_PHOTO_VIEW_H

#include "notebook_view.h"

#include <QByteArray>
#include <QDateTime>
#include <QHash>
#include <QSet>
#include <QIcon>
#include <QImage>
#include <QString>
#include <QStringList>
#include <QWidget>

#include <functional>

#include <stddef.h>
#include <stdint.h>

class QLabel;
class QLineEdit;
class QPushButton;
class QTreeWidget;
class QTreeWidgetItem;
struct fzn_gui_rpc;

class fzn_photo_view : public QWidget {
public:
	fzn_photo_view(fzn_notebook_view_ask_t ask, void *ask_ctx, QWidget *parent = nullptr);
	~fzn_photo_view() override;

	/* A SCRIPTED NODE'S BINARY ANSWERS, for a test; null takes it back. */
	void answer_binary(int (*answer)(void *ctx, const uint8_t *msg, size_t len, uint8_t *reply,
	                                 size_t reply_cap, size_t *reply_len),
	                   void *ctx);

	/* Ask for the photographs and show them. Whether the node answered. */
	bool refresh();

	/* THE HOST'S PLAYER, for a video: its root and what it is called. */
	void on_play(std::function<void(const QByteArray &root, const QString &title)> play);

	/* WHAT A PERSON DOES, public because a headless test cannot click: the
	 * Nth row shown, a month's or a photograph's. Choosing a photograph
	 * shows it where its bytes can be read. */
	void select(int row);
	/* A month chosen, every photograph of it that is not here (sec 2205). */
	bool fetch();
	/* The video chosen handed to the host's player: whether one was. */
	bool play();
	void set_find(const QString &text);
	/* THUMBNAILS still to read, up to `n` of them now: how many were read.
	 * The timer calls it; a test does. Whether row `row` shows one. */
	int read_thumbnails(int n);
	bool has_thumbnail(int row) const;
	/* THE CHOSEN PHOTOGRAPH'S TIME TAKEN, sec 1718: opened for it (false
	 * where none is chosen), set, saved as the person's word, or the
	 * file's own taken back to. Whether the node took it. */
	bool open_date();
	bool date_open() const;
	QDateTime date_shown() const;
	void set_date(const QDateTime &when);
	bool save_date();
	bool use_files_date();

	/* WHAT IS ON SCREEN: each row shown, a month as "MONTH YEAR | N" and its
	 * photographs beneath as "  TIME | CAMERA | SIZE | PLACE | WHERE", a
	 * video's SIZE "W x H, M:SS video"; the picture shown, null for none;
	 * and the status line. */
	QStringList rows() const;
	/* The chosen row's place among those shown, -1 for none. */
	int chosen_row() const;
	QImage shown_picture() const;
	QString status() const;

	/* ON A PHONE'S WIDTH, sec 1705: when it was taken and by what camera; the
	 * size, place and where give way. A host that knows its layout pins it. */
	void set_narrow(bool narrow);

protected:
	void resizeEvent(class QResizeEvent *event) override;

private:
	bool m_narrow = false, m_narrow_pinned = false;
	void lay_narrow(bool narrow);
	QTreeWidgetItem *chosen() const;
	QList<QTreeWidgetItem *> shown() const;
	void apply_filter();
	void show_chosen();
	void set_thumbnail(const QByteArray &root, const QImage &img, bool turn);

	struct fzn_gui_rpc *m_rpc;
	/* THE ROWS AS THEY WERE READ, sec 2206, and how far; the copies another trumps
	 * have a row each too, in no tree. */
	struct fzn_rpc_since *m_since;
	uint64_t m_groups_at = 0;
	bool m_refresh_failed = false;
	int m_videos = 0;
	QSet<QByteArray> m_trumped;
	QHash<QByteArray, QTreeWidgetItem *> m_left_out;
	void fill_whole(const struct fzn_rpc_photo_entry *entries, size_t n);
	void fill_changed(const struct fzn_rpc_photo_entry *entries, size_t n, const uint8_t (*gone)[32], size_t gone_n);
	void place_row(QTreeWidgetItem *p);
	void unplace_row(QTreeWidgetItem *p);
	void want_thumbnail(QTreeWidgetItem *p);
	void no_thumbnail(const QByteArray &root);
	/* The one chosen being drawn, and the small one for a line. */
	class fzn_picture_job *m_drawing, *m_thumbing;

	QLineEdit *m_find;
	QTreeWidget *m_tree;
	QLabel *m_picture;
	QImage m_shown;
	QByteArray m_shown_root;
	QList<QByteArray> m_thumbs_wanted; /* roots, in the order shown */
	/* THOSE DONE WITH, a null icon for one that has none, kept across a refresh. */
	QHash<QByteArray, QIcon> m_thumbs_drawn;
	QByteArray m_thumb_head;   /* the first one's bytes so far */
	bool m_thumb_past = false; /* and it is read past where a camera's own is */
	int m_thumbs_done = 0;
	bool thumbnail_step();
	/* EACH PHOTOGRAPH'S ROW (sec 2205). */
	QHash<QByteArray, QTreeWidgetItem *> m_by_root;
	bool next_thumbnail();
	class fzn_long_work *m_work = nullptr;
	class fzn_fetch_watch *m_fetching = nullptr;
	QString m_fetching_said;
	QList<QByteArray> not_here(const QTreeWidgetItem *month) const;
	bool fetch_month(QTreeWidgetItem *month);
	class QTimer *m_thumb_timer;
	QPushButton *m_fetch;
	QPushButton *m_play_button;
	std::function<void(const QByteArray &, const QString &)> m_play;
	QPushButton *m_refresh;
	QPushButton *m_adjust;
	QWidget *m_date_bar;
	class QDateTimeEdit *m_date;
	QByteArray m_dating; /* the photograph's root */
	QString m_dating_said; /* and as its row says it, sec 2025 */
	bool m_photo_filling = false;
	void date_follows_choice();
	QLabel *m_status;
	QString m_filter_said;
};

#endif /* FZN_GUI_PHOTO_VIEW_H */
