/*
 * HOW HARD EVERY HOST WORKS, one under another: fuzznet sec 1867, the holder's of
 * 2026-12-16, for netcfgd, diskcfgd and fuzzypickles at the least.
 *
 * EACH HOST: its name and its load; a bar for its processors together, and then a small one
 * for each, side by side in as many lines as they take; its memory; and each graphics
 * card and that one's memory. A bar is coloured by how full it is, and the number stands
 * beside it, so nothing is said by colour alone.
 *
 * FED: `set_rows` takes what is known, and whoever has it decides how often. A share that
 * is not known is an empty bar and a dash, and a host not heard from is grey with since
 * when: never shown idle. One asked in turns, between its turns, says its last as it said
 * it, with how long ago. `load_feed.h` feeds it from the node. NO Q_OBJECT AND THEREFORE NO moc.
 */
#ifndef FZN_GUI_LOAD_VIEW_H
#define FZN_GUI_LOAD_VIEW_H

#include <QList>
#include <QString>
#include <QVector>
#include <QWidget>

class QLabel;
class QScrollArea;
class QVBoxLayout;

/* A SHARE in percent, 0 to 100, or this. */
#define FZN_LOAD_UNKNOWN (-1)

struct fzn_load_card {
	QString name; /* empty: "Graphics", numbered where there are several */
	int busy = FZN_LOAD_UNKNOWN;
	quint64 memory = 0, memory_used = 0; /* bytes; `memory` 0 where not known */
};

struct fzn_load_row {
	QString key;  /* the host's, which tells one row from another */
	QString name;
	int load_100 = FZN_LOAD_UNKNOWN; /* the last minute's load, in hundredths */
	int busy = FZN_LOAD_UNKNOWN;
	QVector<int> cpus;
	quint64 memory = 0, memory_used = 0;
	QList<fzn_load_card> cards;
	int away_s = 0; /* seconds since it was heard, 0 for one that is */
	/* ASKED IN TURNS, sec 2053: one of an estate past what a round asks at once, whose turn
	 * this is not. What it said last is shown with its age, as it said it: no silence, and
	 * so never grey. */
	bool waits = false;
	bool visited = false; /* a machine visited by a login (sec 1835), of no estate of one's own */
	QString instead; /* why it says nothing: shown in place of every bar, where not empty */
};

class fzn_load_host;

class fzn_load_view : public QWidget {
public:
	explicit fzn_load_view(QWidget *parent = nullptr);

	/* WHAT IS KNOWN NOW, in the order to show it. A host shown already keeps its place on
	 * the screen's scroll. */
	void set_rows(const QList<fzn_load_row> &rows);

	/* Why there is nothing, or nothing new: over the hosts, empty for nothing. */
	void set_notice(const QString &words);

	int hosts() const { return (int)m_hosts.size(); }
	/* A host as it is said to somebody who does not see it. */
	QString said(int i) const;

private:
	QLabel *m_notice;
	QScrollArea *m_scroll;
	QWidget *m_list;
	QVBoxLayout *m_rows;
	QVector<fzn_load_host *> m_hosts;
};

#endif /* FZN_GUI_LOAD_VIEW_H */
