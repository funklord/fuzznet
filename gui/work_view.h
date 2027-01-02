/*
 * THE ESTATE'S LONG WORK, as a person looks in on it: project.md sec 1705.
 *
 * The holder, 2026-12-05: anything that may run long, anywhere in the
 * estate, has a progress view a person can open from any GUI node, without
 * bothering a person who is not interested. So nothing here pops up or
 * asks: a host shows `summary()` quietly where it keeps such things -- a
 * status bar, a tab's title -- and opens this view when the person wants
 * to look, as a file manager's operations panel or a mail client's
 * activity window is opened.
 *
 * EACH DEVICE OF THE ESTATE A ROW, this one first, and under it what it is
 * doing that runs long: looking at the library's pictures, tunes and videos
 * (sec 1704), keeping a copy (sec 1473), fetching a file, removing copies
 * another trumps -- each with how far it has got, in its own unit, and
 * since when. A device with nothing running says so; one not reached says
 * that, rather than being left out.
 *
 * Asked of each host by the node's `jobs` procedure (`rrpc jobs at HOST`,
 * fzn_rpc_jobs), which reads what the host already counts, so looking
 * changes nothing anywhere. Through the typed client on the host's ask
 * callback, as every view is. NO Q_OBJECT AND THEREFORE NO moc.
 */
#ifndef FZN_GUI_WORK_VIEW_H
#define FZN_GUI_WORK_VIEW_H

#include "notebook_view.h"

#include <QByteArray>
#include <QList>
#include <QString>
#include <QStringList>
#include <QWidget>

#include <vector>

class QLabel;
class QTreeWidget;
struct fzn_gui_rpc;

class fzn_work_view : public QWidget {
public:
	fzn_work_view(fzn_notebook_view_ask_t ask, void *ask_ctx, QWidget *parent = nullptr);
	~fzn_work_view() override;

	/* Every device asked again: this one at once, false where it did not
	 * answer; the others one at a time off the window's thread (sec 2202),
	 * each shown with what it said last until it answers. `asking` until the
	 * last has. A program's own ask is called on the window's thread unless
	 * it says that it may be called on others (gui/ask_aside.h). */
	bool refresh();
	bool asking() const;
	void ask_from_threads(bool safe);
	/* ONE QUIET LINE for a host to show, empty when nothing runs anywhere:
	 * "Working: 3 things on 2 devices". */
	QString summary() const;
	/* THE CHOSEN ROW'S ACT: a file that waits for Wi-Fi fetched now (sec 2400), or AN ADD CANCELLED, when it is this device's running one
	 * (sec 1802); and whether the chosen row is one, and choosing a job. */
	bool cancel();
	bool can_cancel() const;
	bool choose_row(int device, int job);

	/* WHAT IS ON SCREEN, for a test: each row, indented by its depth, its
	 * cells joined by " | "; the status line. */
	QStringList rows() const;
	QString status() const;

	/* ON A PHONE'S WIDTH, since when gives way. */
	void set_narrow(bool narrow);

protected:
	void resizeEvent(class QResizeEvent *event) override;

private:
	struct device;
	void show_devices();
	void ask_next();
	struct fzn_gui_rpc *m_rpc;
	class fzn_ask_aside *m_aside;
	std::vector<device> m_devices; /* this one first */
	QList<QByteArray> m_to_ask;
	QLabel *m_status;
	class fzn_metered_line *m_waits;
	QTreeWidget *m_tree;
	class QPushButton *m_cancel = nullptr;
	QString m_summary;
	bool m_narrow = false, m_narrow_pinned = false;
};

#endif /* FZN_GUI_WORK_VIEW_H */
