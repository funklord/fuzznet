/* THE ROW A PERSON HAS CHOSEN, FOR A VIEW THAT ACTS BY ITS NUMBER, sec 1225.
 *
 * Every view here refreshes by filling its lists again, and a host refreshes
 * on its own clock -- fuzzypickles every two seconds while a page shows. What
 * a reader had -- the row and the cell, the branches folded, the scroll -- is
 * kept across that by qtkit_keep_place, and a view that asks no more uses it
 * itself (sec 2176). This is what it leaves to us:
 *
 * - restore() says WHICH ROW is chosen again, or -1, for a view that shows a
 *   detail of it or enables what may be done with it, and had_choice() whether
 *   there was one;
 * - a TABLE FILLED IN PLACE, by setRowCount() and setItem(): its choice stands
 *   on the row's number, and qtkit's is for a list cleared first. A row come
 *   above the chosen one left both chosen, and one gone left whatever had
 *   come to its place. So the choice is let go where another row stands there.
 *   Where the same does, nothing is touched, and a screen reader is not told
 *   of the row again at every refresh.
 *
 * One row at a time: a list where several are chosen is qtkit's.
 *
 * fzn_keep_answer, below, does the same for the status line, and
 * fzn_fill_choice for a chooser an act is aimed with, and fzn_typed_or_chosen
 * for a button that acts on what is typed or on a row.
 * A refill held while a press is down on the list, or a menu is open, is
 * qtkit_refill's (sec 1989; sec 2045).
 *
 * Header-only, so a view takes it without a line in any link rule, here
 * or in a consumer's build. */

#ifndef FZN_GUI_KEEP_PLACE_H
#define FZN_GUI_KEEP_PLACE_H

#include <QAbstractItemView>
#include <QComboBox>
#include <QItemSelectionModel>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QVariant>

#include <qtkit/qtkit_list.h>
#include <qtkit/qtkit_refill.h>

class fzn_keep_place {
public:
	explicit fzn_keep_place(QAbstractItemView *view, int column = 0, int role = Qt::DisplayRole)
	        : m_view(view), m_column(column), m_role(role), m_place(view, column, role)
	{
		if (row() >= 0)
			m_key = key();
	}

	~fzn_keep_place() { restore(); }

	fzn_keep_place(const fzn_keep_place &) = delete;
	fzn_keep_place &operator=(const fzn_keep_place &) = delete;

	/* The place put back. The row chosen again, under its own parent, or
	 * -1; after the first call, the same answer. */
	int restore()
	{
		if (m_done || !m_view || !m_view->selectionModel())
			return m_row;
		m_done = true;
		if (had_choice() && key() != m_key)
			m_view->selectionModel()->reset();
		m_place.restore();
		m_row = had_choice() ? row() : -1;
		/* ONE OF TWO CALLED THE SAME, and another row than it was. */
		if (m_row >= 0)
			m_view->selectionModel()->select(m_view->currentIndex(),
			                                 QItemSelectionModel::ClearAndSelect | QItemSelectionModel::Rows);
		return m_row;
	}

	/* Whether a row was chosen when this was made. */
	bool had_choice() const { return m_key.isValid(); }

private:
	/* The row chosen now, and what it is known by. */
	int row() const
	{
		const QModelIndex at = m_view ? m_view->currentIndex() : QModelIndex();
		return at.isValid() && m_view->selectionModel()->isSelected(at) ? at.row() : -1;
	}
	QVariant key() const { return m_view->currentIndex().siblingAtColumn(m_column).data(m_role); }

	QAbstractItemView *m_view;
	int m_column, m_role;
	QVariant m_key;
	qtkit_keep_place m_place;
	int m_row = -1;
	bool m_done = false;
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

/* A CHOOSER AN ACT IS AIMED WITH, filled again, sec 2199: what was chosen is
 * chosen still, known by its data where it has any and else by its text; and
 * where it is gone NOTHING IS, until somebody chooses. qtkit_fill_combo left to
 * itself takes the first then, which is right for a sound card and not for whom
 * a button acts on: "Let it copy", pressed a moment after a refresh, let another
 * device copy. The first is chosen at the first fill alone.
 *
 * A view gives its chooser a placeholder text, which is what stands there then,
 * and its act refuses a row of -1. `gone`, where given, is the text of what was
 * chosen and is no longer there, for the view to say; "" otherwise. A chooser
 * whose list is open is left for the next refresh, so a view looks up what is
 * chosen by its data and not by its row. */
#define FZN_HAD_CHOICE "fzn_had_choice"

inline void fzn_fill_choice(QComboBox *combo, const QList<qtkit_combo_item> &items, QString *gone = nullptr)
{
	const int row = combo->currentIndex();
	const QVariant data = combo->itemData(row);
	const QString text = combo->itemText(row);
	int at = -1;

	if (gone)
		gone->clear();
	for (int i = 0; row >= 0 && at < 0 && i < items.size(); i++)
		if (data.isValid() ? items.at(i).data == data : items.at(i).text == text)
			at = i;
	if (row < 0 && !items.isEmpty() && !combo->property(FZN_HAD_CHOICE).toBool())
		at = 0;
	(void)qtkit_fill_combo(combo, items, at);
	if (combo->currentIndex() >= 0)
		combo->setProperty(FZN_HAD_CHOICE, true);
	else if (gone && row >= 0)
		*gone = text;
}

/* THE CHOOSER IS ABOUT SOMETHING ELSE NOW, another group: emptied, and its next
 * fill is a first one. */
inline void fzn_forget_choice(QComboBox *combo)
{
	combo->clear();
	combo->setProperty(FZN_HAD_CHOICE, false);
}

/* A KEY TYPED, OR THE ROW CHOSEN: WHICHEVER CAME LAST (sec 2199).
 *
 * A line takes a key and a list beside it has rows, and one button acts on
 * either. What was typed won whenever there was any, so a row chosen after was
 * passed over and "Remove root" removed another. fzn_watch_typed is called once,
 * where they are made; fzn_typed_or_chosen says what the button is for. Tab into
 * a list makes its first row the current one and selects nothing: that is no
 * choice. Nor is a refill that puts the same row back. */
#define FZN_ROW_CAME_LAST "fzn_row_came_last"
#define FZN_ROW_CHOSEN "fzn_row_chosen"

inline QString fzn_chosen_row(const QListWidget *list, int role)
{
	const QListWidgetItem *item = list ? list->currentItem() : nullptr;

	return item && item->isSelected() ? item->data(role).toString() : QString();
}

inline void fzn_watch_typed(QLineEdit *typed, const QList<QListWidget *> &lists, int role)
{
	QObject::connect(typed, &QLineEdit::textChanged, typed, [lists](const QString &text) {
		for (QListWidget *list : lists)
			if (!text.trimmed().isEmpty())
				list->setProperty(FZN_ROW_CAME_LAST, false);
	});
	for (QListWidget *list : lists) {
		QObject::connect(list, &QListWidget::itemSelectionChanged, list, [list, role]() {
			const QString row = fzn_chosen_row(list, role);

			if (row.isEmpty() || row == list->property(FZN_ROW_CHOSEN).toString())
				return;
			list->setProperty(FZN_ROW_CHOSEN, row);
			list->setProperty(FZN_ROW_CAME_LAST, true);
		});
		QObject::connect(list, &QListWidget::itemClicked, list, [list]() { list->setProperty(FZN_ROW_CAME_LAST, true); });
	}
}

inline QString fzn_typed_or_chosen(const QLineEdit *typed, const QListWidget *list, int role)
{
	const QString key = typed->text().trimmed(), row = fzn_chosen_row(list, role);

	return key.isEmpty() || (!row.isEmpty() && list->property(FZN_ROW_CAME_LAST).toBool()) ? row : key;
}

#endif
