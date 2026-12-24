/* A PERSON'S PLACE IN A LIST, KEPT ACROSS A REFRESH, sec 1225.
 *
 * Every view here refreshes by clearing its tables and filling them again,
 * and a host refreshes on its own clock -- fuzzypickles every two seconds
 * while a page shows. Each refresh dropped the row the person had chosen
 * (and with it whatever the choice enabled: Advertise, Ask, Show on a map)
 * and threw the reader back to the top of the list. fuzzypickles put the
 * row back by its cells and kept each table's scroll value around every
 * refresh, in each page it hosted a view in; this is that, once, in the
 * view.
 *
 * Made before the table is cleared, it notes the chosen row's KEY -- the
 * text of one column, or a value under a role -- and the scroll position.
 * restore(), after the refill, chooses the row holding that key again,
 * wherever it now is, and puts the scroll back; the destructor restores
 * if nobody did. A key no longer there chooses nothing, which is the
 * honest answer: the thing chosen has gone.
 *
 * fzn_keep_answer, below, does the same for the status line.
 * fzn_press_hold, below, holds a refill while a press is down on the list.
 *
 * Header-only, so a view takes it without a line in any link rule, here
 * or in a consumer's build. */

#ifndef FZN_GUI_KEEP_PLACE_H
#define FZN_GUI_KEEP_PLACE_H

#include <QAbstractItemModel>
#include <QAbstractItemView>
#include <QEvent>
#include <QItemSelectionModel>
#include <QLabel>
#include <QMouseEvent>
#include <QObject>
#include <QScrollBar>
#include <QTimer>
#include <QVariant>

#include <functional>

class fzn_keep_place {
public:
	explicit fzn_keep_place(QAbstractItemView *view, int column = 0, int role = Qt::DisplayRole)
	        : m_view(view), m_column(column), m_role(role)
	{
		if (!m_view || !m_view->model())
			return;
		const QModelIndex at = m_view->currentIndex();
		const bool chosen = at.isValid() && m_view->selectionModel()
		                    && m_view->selectionModel()->isSelected(at);
		if (chosen) {
			m_key = m_view->model()->index(at.row(), m_column, at.parent()).data(m_role);
			m_at_column = at.column();
		}
		m_scroll = m_view->verticalScrollBar() ? m_view->verticalScrollBar()->value() : 0;
	}

	~fzn_keep_place() { restore(); }

	fzn_keep_place(const fzn_keep_place &) = delete;
	fzn_keep_place &operator=(const fzn_keep_place &) = delete;

	/* Choose the kept key's row again and put the scroll back. The row it
	 * chose, under its own parent, or -1; again after the first call, the
	 * same answer. */
	int restore()
	{
		if (m_done || !m_view || !m_view->model())
			return m_row;
		m_done = true;
		if (m_key.isValid()) {
			const QModelIndex row = find(QModelIndex());
			/* IN THE CELL IT WAS IN: put back in the first, a person moving
			 * along a row by the keyboard was sent to its start at every
			 * refresh (fuzzypickles' a11y walk). */
			const QModelIndex at = row.isValid() && m_at_column < m_view->model()->columnCount(row.parent())
			                               ? row.siblingAtColumn(m_at_column)
			                               : row;
			if (at.isValid()) {
				m_view->setCurrentIndex(at);
				m_row = at.row();
			}
		}
		/* The geometry first: a scroll bar's range is set when the items
		 * are laid out, and a value past it now would be cut to the top. */
		m_view->doItemsLayout();
		if (m_view->verticalScrollBar())
			m_view->verticalScrollBar()->setValue(m_scroll);
		return m_row;
	}

	/* Whether a row was chosen when this was made. */
	bool had_choice() const { return m_key.isValid(); }

private:
	/* The first row under PARENT, at any depth, holding the key: a list
	 * kept under headings -- conversations under People and Groups -- has
	 * its rows one level down. Column 0 of that row. */
	QModelIndex find(const QModelIndex &parent) const
	{
		const QAbstractItemModel *model = m_view->model();
		for (int r = 0; r < model->rowCount(parent); r++) {
			if (model->index(r, m_column, parent).data(m_role) == m_key)
				return model->index(r, 0, parent);
			const QModelIndex below = find(model->index(r, 0, parent));
			if (below.isValid())
				return below;
		}
		return QModelIndex();
	}

	QAbstractItemView *m_view;
	int m_column, m_role;
	QVariant m_key;
	int m_scroll = 0, m_row = -1, m_at_column = 0;
	bool m_done = false;
};

/* NOT REFILLED UNDER A FINGER (fuzzypickles' Android walk, item 3; sec
 * 1989). A list cleared between a row's press and its release has deleted
 * the row pressed, and the release then clicks nothing -- one tap in
 * fourteen lost, on a list its view refills on its own watch as well as
 * when the host asks. And a list filled again in place while a finger is
 * down moves the rows around it -- a contact added above, a person whose
 * new fix reorders a table -- so the name let go of is another's
 * (fuzzypickles' "Send to"). The keeper above puts back the row chosen; it
 * cannot put back a press.
 *
 * Made on a view, it watches the presses on its viewport. A refill asks
 * first: hold() answers true while a press is down, and the refill is then
 * owed -- done by `again` once the press has been released and the view
 * has taken the release; hold(fill) is the same with the refill given,
 * the latest kept and run in place of `again`. With nothing pressed both
 * answer false and the caller fills now. A press ends with the last
 * button's release, a touch's end or cancel, the viewport hidden (its page
 * left), or HOLD_MOST_MS without a release (the pointer grabbed
 * elsewhere), so nothing is held for ever. Parented to the view, so it
 * goes with it; no Q_OBJECT, as nothing here needs moc. */
class fzn_press_hold : public QObject {
public:
	static constexpr int HOLD_MOST_MS = 3000;

	explicit fzn_press_hold(QAbstractItemView *view, std::function<void()> again = nullptr)
	        : QObject(view), m_again(std::move(again))
	{
		m_most.setSingleShot(true);
		m_most.setInterval(HOLD_MOST_MS);
		QObject::connect(&m_most, &QTimer::timeout, this, [this]() { let_go(m_presses); });
		if (view && view->viewport())
			view->viewport()->installEventFilter(this);
	}

	/* Whether a refill must wait for the press to end; if so it is owed. */
	bool hold()
	{
		if (m_down)
			m_owed = true;
		return m_down;
	}

	/* The same, with the refill to run once the press ends. */
	bool hold(std::function<void()> fill)
	{
		if (!hold())
			return false;
		m_due = std::move(fill);
		return true;
	}

	bool pressed() const { return m_down; }
	bool held() const { return m_down; }

protected:
	bool eventFilter(QObject *watched, QEvent *event) override
	{
		switch (event->type()) {
		case QEvent::MouseButtonPress:
		case QEvent::MouseButtonDblClick:
		case QEvent::TouchBegin:
			m_down = true;
			m_presses++;
			m_most.start();
			break;
		case QEvent::MouseButtonRelease:
			if (static_cast<QMouseEvent *>(event)->buttons() == Qt::NoButton)
				end();
			break;
		case QEvent::TouchEnd:
		case QEvent::TouchCancel:
		case QEvent::Hide:
			end();
			break;
		default:
			break;
		}
		return QObject::eventFilter(watched, event);
	}

private:
	/* AFTER THE VIEW HAS TAKEN IT, from the event loop: the click the
	 * release makes is of the row still there, and a refill its handler
	 * asks for waits too. */
	void end()
	{
		if (!m_down)
			return;
		const unsigned presses = m_presses;
		QTimer::singleShot(0, this, [this, presses]() { let_go(presses); });
	}

	/* The press ended -- unless another began since -- and an owed refill
	 * done. */
	void let_go(unsigned presses)
	{
		if (!m_down || presses != m_presses)
			return;
		m_most.stop();
		m_down = false;
		if (!m_owed)
			return;
		m_owed = false;
		std::function<void()> fill = std::move(m_due);
		m_due = nullptr;
		if (fill)
			fill();
		else if (m_again)
			m_again();
	}

	std::function<void()> m_again, m_due;
	QTimer m_most;
	unsigned m_presses = 0;
	bool m_down = false, m_owed = false;
};

/* AND THE ANSWER TO THE PERSON'S LAST ACT, sec 1225. A view's status line
 * carries two kinds of words: the view's own -- a refresh's failure, "No
 * contacts yet.", a choice's grant -- and the answer to something the person
 * did: "Asked 3 hosts", "alice is let in.". A refresh says its own again,
 * and used to blank the line on success, taking the answer with it two
 * seconds after the person read it.
 *
 * So the view marks what it says itself, with said() after writing it, and
 * a refresh that succeeds calls restore() last: an answer -- anything in
 * the line the view did not mark -- is put back; the view's own words stay
 * as the refresh left them. A refresh that fails restores nothing, and
 * marks its failure, which the next success then replaces. The mark is a
 * property on the label, so a view needs no member for it. */
class fzn_keep_answer {
public:
	explicit fzn_keep_answer(QLabel *status) : m_status(status)
	{
		if (!m_status)
			return;
		m_before = m_status->text();
		m_answered = !m_before.isEmpty() && m_before != m_status->property(SAID).toString();
	}

	/* The line holds the view's own words now. */
	static void said(QLabel *status)
	{
		if (status)
			status->setProperty(SAID, status->text());
	}

	/* THE PERSON DID SOMETHING ELSE -- another week, another filter -- so
	 * the last answer is dropped, not carried over the new list (sec
	 * 1733). */
	static void drop(QLabel *status)
	{
		if (!status)
			return;
		status->clear();
		said(status);
	}

	/* After a refresh that worked: the answer back, if there was one. */
	void restore()
	{
		said(m_status);
		if (m_status && m_answered)
			m_status->setText(m_before);
	}

private:
	static constexpr const char *SAID = "fzn_view_said";
	QLabel *m_status;
	QString m_before;
	bool m_answered = false;
};

#endif
