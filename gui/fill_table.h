/*
 * A TABLE OF HUNDREDS FILLED IN PLACE, sec 2355.
 *
 * A column as wide as what it holds (QHeaderView::ResizeToContents) is measured
 * again at every cell set in a table on the screen, each time over the rows
 * seen, and a word set that stood there already counts as set. Three hundred
 * hosts of four cells each held the window for seven seconds at a refresh, and
 * programs refresh every two.
 *
 * fzn_fill_cell sets a cell only where it says something else. fzn_table_still,
 * alive while the cells are set, has such columns measured once, as it goes.
 *
 * Header-only, so a view takes it without a line in any link rule.
 */
#ifndef FZN_GUI_FILL_TABLE_H
#define FZN_GUI_FILL_TABLE_H

#include <QHeaderView>
#include <QList>
#include <QString>
#include <QTableWidget>
#include <QTableWidgetItem>

/* The cell at `row`, `column`, made where there is none, saying `text`. */
inline QTableWidgetItem *fzn_fill_cell(QTableWidget *table, int row, int column, const QString &text)
{
	QTableWidgetItem *item = table->item(row, column);

	if (!item)
		table->setItem(row, column, item = new QTableWidgetItem(text));
	else if (item->text() != text)
		item->setText(text);
	return item;
}

class fzn_table_still {
public:
	explicit fzn_table_still(QHeaderView *header) : m_header(header)
	{
		for (int i = 0; i < header->count(); i++)
			if (header->sectionResizeMode(i) == QHeaderView::ResizeToContents) {
				m_sections << i;
				header->setSectionResizeMode(i, QHeaderView::Fixed);
			}
	}
	~fzn_table_still() { go(); }
	fzn_table_still(const fzn_table_still &) = delete;
	fzn_table_still &operator=(const fzn_table_still &) = delete;

	/* FILLED: as wide as what they hold, from here on. */
	void go()
	{
		for (int i : m_sections)
			m_header->setSectionResizeMode(i, QHeaderView::ResizeToContents);
		m_sections.clear();
	}

private:
	QHeaderView *m_header;
	QList<int> m_sections;
};

#endif
