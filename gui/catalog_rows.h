/*
 * THE ROWS OF ONE VERSION, OR OF WHAT CHANGED BETWEEN TWO, fuzznet sec 2134:
 * a model over a million paths, for `catalog_view.cpp` alone.
 *
 * A row is what is shown of a path and where the version's file has the
 * rest, and its words are made as they are drawn. A QTableWidget kept four
 * items a path, and laid its columns out again at each batch: sec 2134 has
 * what a million of them cost.
 *
 * A FIND looks through the rows a step at a time (`match`), and the rows it
 * keeps are a list of their own beside the whole; rows added while one
 * stands are looked through as they come.
 *
 * NO Q_OBJECT AND THEREFORE NO moc: it adds no signal of its own.
 */
#ifndef FZN_GUI_CATALOG_ROWS_H
#define FZN_GUI_CATALOG_ROWS_H

#include "plain_label.h"

#include <QAbstractTableModel>
#include <QString>
#include <QStringList>

#include <deque>
#include <functional>
#include <memory>
#include <vector>

#include <stdint.h>
#include <string.h>

struct fzn_catalog_row {
	enum { PATH, GONE, ADDED, CHANGED, UNSET };

	const char *path = ""; /* the model's own copy, as the version has it */
	uint64_t size = 0, link = 0;
	int64_t modified = 0;
	/* WHERE ITS ITEM IS, in the version it is read of, and for one that
	 * changed in the earlier one too: `fzn_file_catalog_reader_at`. */
	uint64_t at = 0, was_at = 0;
	uint32_t path_len = 0, target_len = 0; /* a symlink's target follows the path */
	uint32_t differs = 0, unset = 0;
	uint8_t kind = PATH, type = 0, step = 0, mount = 0;
};

class fzn_catalog_rows : public QAbstractTableModel {
public:
	using QAbstractTableModel::QAbstractTableModel;

	/* The words of one cell, the view's; the first column's are what a find
	 * looks in. */
	std::function<QString(const fzn_catalog_row &row, int column)> words;

	void begin(const QStringList &heads)
	{
		beginResetModel();
		m_heads = heads;
		m_all.clear();
		m_kept.clear();
		m_text.clear();
		m_pending.clear();
		m_room = 0;
		m_looked = 0;
		endResetModel();
	}

	/* ONE MORE, its path and target copied; shown by the next `flush`. */
	void add(fzn_catalog_row row, const char *path, size_t path_len, const char *target = nullptr, size_t target_len = 0)
	{
		const size_t need = path_len + target_len;

		if (need > m_room) {
			const size_t room = need > BLOCK ? need : BLOCK;

			m_text.push_back(std::make_unique<char[]>(room));
			m_free = m_text.back().get();
			m_room = room;
		}
		if (path_len)
			memcpy(m_free, path, path_len);
		if (target_len)
			memcpy(m_free + path_len, target, target_len);
		row.path = m_free;
		row.path_len = (uint32_t)path_len;
		row.target_len = (uint32_t)target_len;
		m_free += need;
		m_room -= need;
		m_pending.push_back(row);
	}

	/* THE ROWS ADDED, shown at once: one insertion for a step's many. */
	void flush()
	{
		if (m_pending.empty())
			return;
		if (m_find.isEmpty())
			beginInsertRows({}, (int)m_all.size(), (int)(m_all.size() + m_pending.size()) - 1);
		m_all.insert(m_all.end(), m_pending.begin(), m_pending.end());
		m_pending.clear();
		if (m_find.isEmpty())
			endInsertRows();
	}

	/* ONLY THE PATHS HOLDING `text`, in either case; "" all of them. The
	 * looking is `match`'s. */
	void find(const QString &text)
	{
		beginResetModel();
		m_find = text;
		m_kept.clear();
		m_looked = 0;
		endResetModel();
	}

	/* UP TO `most` MORE ROWS LOOKED IN: whether any are left. */
	bool match(size_t most)
	{
		std::vector<uint32_t> found;

		if (m_find.isEmpty())
			return false;
		for (; most && m_looked < m_all.size(); most--, m_looked++)
			if (words(m_all[m_looked], 0).contains(m_find, Qt::CaseInsensitive))
				found.push_back((uint32_t)m_looked);
		if (!found.empty()) {
			beginInsertRows({}, (int)m_kept.size(), (int)(m_kept.size() + found.size()) - 1);
			m_kept.insert(m_kept.end(), found.begin(), found.end());
			endInsertRows();
		}
		return m_looked < m_all.size();
	}

	int rowCount(const QModelIndex &parent = {}) const override
	{
		return parent.isValid() ? 0 : m_find.isEmpty() ? (int)m_all.size() : (int)m_kept.size();
	}
	int columnCount(const QModelIndex &parent = {}) const override { return parent.isValid() ? 0 : (int)m_heads.size(); }

	/* The row shown at `at`, null past the last. */
	const fzn_catalog_row *row(int at) const
	{
		if (at < 0 || at >= rowCount())
			return nullptr;
		return &m_all[m_find.isEmpty() ? (size_t)at : (size_t)m_kept[(size_t)at]];
	}
	const std::deque<fzn_catalog_row> &all() const { return m_all; }

	QVariant data(const QModelIndex &index, int role) const override
	{
		const fzn_catalog_row *r = index.isValid() ? row(index.row()) : nullptr;

		if (!r || (role != Qt::DisplayRole && role != Qt::ToolTipRole))
			return {};
		/* A NAME IS ANYBODY'S TEXT: never markup in a tip. */
		return role == Qt::ToolTipRole ? fzn_plain_tip(words(*r, index.column())) : words(*r, index.column());
	}

	QVariant headerData(int section, Qt::Orientation way, int role) const override
	{
		if (way != Qt::Horizontal || role != Qt::DisplayRole || section < 0 || section >= m_heads.size())
			return {};
		return m_heads[section];
	}

private:
	static constexpr size_t BLOCK = 1u << 20;

	QStringList m_heads;
	std::deque<fzn_catalog_row> m_all;
	std::vector<fzn_catalog_row> m_pending;
	std::vector<uint32_t> m_kept;
	std::vector<std::unique_ptr<char[]>> m_text;
	char *m_free = nullptr;
	size_t m_room = 0, m_looked = 0;
	QString m_find;
};

#endif /* FZN_GUI_CATALOG_ROWS_H */
