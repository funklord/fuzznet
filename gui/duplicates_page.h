/*
 * THE LIBRARY'S DUPLICATES, as a person looks them over: project.md sec
 * 1704. The same picture, tune or video held as other bytes, a group at a
 * time, as long-used duplicate finders lay them out (dupeGuru's results:
 * each group its reference copy, the one kept, and its copies under it):
 *
 *   - A GROUP a row, saying how its copies were found -- they look alike,
 *     sound alike, or are one recording by AcoustID's word -- and under it
 *     each copy: its name, its size, what it is (pixels, or its length and
 *     bytes a second, and whether it loses nothing), and where it is held.
 *     The copy that trumps comes first, in bold, "kept".
 *   - HOW FAR IT HAS GOT, in one quiet line: how many of the library's
 *     media files have been looked at, how many wait on this device, and
 *     what the copies come to.
 *   - WHAT THE ESTATE DOES WITH THEM, a chooser -- listed only, removed on
 *     every device, or not looked for -- the estate's own setting
 *     (`library/duplicates`). Choosing to remove says first what would go,
 *     and goes only when the person says so on the line under it.
 *   - MORE CHOICES, under a tick so the page stays short: which copy is kept
 *     (`library/trump`: the best, the smallest, the largest file) and how
 *     duplicates are found (`library/duplicates-by`).
 *
 * Embedded in the library view, which fuzzypickles hosts, so no host has a
 * new view to place. Through the typed client on the host's ask callback,
 * as every view is. NO Q_OBJECT AND THEREFORE NO moc.
 */
#ifndef FZN_GUI_DUPLICATES_PAGE_H
#define FZN_GUI_DUPLICATES_PAGE_H

#include <QByteArray>
#include <QHash>
#include <QString>
#include <QStringList>
#include <QWidget>

class QCheckBox;
class QPushButton;
class QLabel;
class QTreeWidget;
class fzn_combo_box;
class fzn_notice_line;
struct fzn_gui_rpc;

class fzn_duplicates_page : public QWidget {
public:
	/* `rpc` the library view's, which outlives the page; `notice` the line
	 * its host already speaks on, so one view has one -- or nullptr, and the
	 * page has its own. */
	fzn_duplicates_page(struct fzn_gui_rpc *rpc, QWidget *parent = nullptr, fzn_notice_line *notice = nullptr);

	/* THE FILES' NAMES AND KINDS, by root, as the library last listed them:
	 * a copy is shown by its name. */
	void set_names(const QHash<QByteArray, QPair<QString, QString>> &names);
	/* Read again from the node: the groups, how far it has got, the
	 * settings. false where the node did not answer. */
	bool refresh();

	/* WHAT IS ON SCREEN, for a test: each row of the tree, indented by its
	 * depth, its cells joined by " | "; the status line; the line under the
	 * chooser. */
	QStringList rows() const;
	QString status() const;
	QString notice() const;
	/* The chooser's index: 0 listed, 1 removed on every device, 2 not
	 * looked for; the kept-copy presets' and the three ticks' states. */
	int mode() const;
	void choose_mode(int mode);
	void choose_trump(int preset);
	void tick_method(int method, bool on);
	/* The line's own action, as a tap on it. */
	bool confirm();
	/* ON A PHONE'S WIDTH, the size and where give way to the line under the
	 * tree, which says all of the copy chosen; the library view says when. */
	void set_narrow(bool narrow);
	/* A PERSON'S WORD ON THE CHOSEN COPY, sec 1705: kept whatever the order
	 * says, or taken back where it was; kept only, its group's other copies
	 * removed everywhere once confirmed. false where no copy is chosen. */
	bool keep();
	bool keep_only();
	/* Choose a row by its place among rows(), and what the line says of it. */
	void choose(int row);
	QString detail() const;

private:
	void read_settings();
	void set_setting(const char *key, const QString &value);

	struct fzn_gui_rpc *m_rpc;
	QHash<QByteArray, QPair<QString, QString>> m_names;
	QLabel *m_status;
	QTreeWidget *m_tree;
	QLabel *m_detail;
	QPushButton *m_keep;
	QPushButton *m_keep_only;
	void chosen_changed();
	fzn_combo_box *m_mode;
	QCheckBox *m_more;
	QWidget *m_choices;
	fzn_combo_box *m_trump;
	QCheckBox *m_by[3];
	fzn_notice_line *m_notice;
	bool m_reading = false;
	/* THE THREE SETTINGS NOT READ, sec 2025: mode, trump, ways; their controls wait. */
	bool m_unread[3] = { false, false, false };
	bool unread(int which);
	uint64_t m_copies = 0, m_bytes = 0;
};

#endif /* FZN_GUI_DUPLICATES_PAGE_H */
