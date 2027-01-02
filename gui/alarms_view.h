/*
 * What is wrong on the estate's machines, as a widget: fuzznet sec 1817.
 *
 * A ROW AN ALARM: the machine it is on, by the name the person knows it by
 * (gui/host_names.h), what is wrong in its own sentence, how bad -- said in a
 * word as well as by weight, never by colour alone -- and since when. Unseen
 * ones first and in bold; "Mark seen" quiets the chosen one.
 *
 * ONE THING WRONG ON MANY MACHINES IS ONE ROW, sec 2355, with how many it is on
 * and the worst of it; "Each machine" shows them under it, and "Mark seen" on it
 * marks it on all of them.
 *
 * A BAD ONE CHOSEN SAYS WHAT WOULD GO WITH THE MACHINE, sec 2215: how many
 * files of the library it alone has, asked as a person chooses the row.
 *
 * NOTHING HERE CLEARS AN ALARM. The holder's rule: an alarm goes when the
 * machine that raised it finds the problem gone. Seen is all a person adds,
 * and an alarm raised again later is unseen again.
 *
 * refresh() is one `list alarm` and the names, cheap enough for a host to call
 * on every `alarm` event the node publishes. "Nothing is wrong." and "the node
 * did not answer" are different words. NO Q_OBJECT AND THEREFORE NO moc.
 */
#ifndef FZN_GUI_ALARMS_VIEW_H
#define FZN_GUI_ALARMS_VIEW_H

#include "notebook_view.h"

#include <QHash>
#include <QList>
#include <QSet>
#include <QString>
#include <QStringList>
#include <QWidget>

struct fzn_gui_rpc;
class QLabel;
class QPushButton;
class QTableWidget;

/* THE LINE FOR A HOST'S NOTICE BAR (gui/notice_line.h), asked on every `alarm`
 * event: empty while nothing unseen stands; one unseen alarm said whole, by its
 * machine's name ("backup03: Critical: RAID 6 degraded"); several counted, the
 * worst first ("3 alarms not yet seen; the worst on backup03: ..."). A host
 * offers it with the action "Show alarms". */
QString fzn_alarms_notice(fzn_notebook_view_ask_t ask, void *ask_ctx);
/* THE SAME, AND WHETHER THE NODE ANSWERED, sec 2162, as fzn_clock_notice_read:
 * `*text` is empty either way, and only where it answered is that none; else a
 * host keeps up what it shows. */
bool fzn_alarms_notice_read(fzn_notebook_view_ask_t ask, void *ask_ctx, QString *text);

/* ONE MATTER ON MORE MACHINES THAN THIS is one row, sec 2355, opened to its machines. */
#define FZN_ALARMS_FOLD_PAST 3

class fzn_alarms_view : public QWidget {
public:
	fzn_alarms_view(fzn_notebook_view_ask_t ask, void *ask_ctx, QWidget *parent = nullptr);
	~fzn_alarms_view() override;

	/* Ask for every alarm and show them. Whether the node answered. */
	bool refresh();
	/* THE CHOSEN ROW, and a person marking it seen: whether the node took it. */
	void select(int row);
	bool mark_seen();
	/* A MATTER ON MANY MACHINES (sec 2355), the chosen row's: each machine of it shown under it,
	 * or it as one row again. Whether the row was of such a one. Mark seen on its row marks it
	 * on every machine, a step at a time from the event loop: `marking` while it goes on. */
	bool open_chosen();
	bool marking() const;

	/* WHAT IS ON SCREEN: each row as "MACHINE: LEVEL: TEXT", with " (seen)"
	 * after a seen one; how many are unseen; the status line. */
	QStringList rows() const;
	int unseen() const;
	QString status() const;
	/* The binary asks answered by a test, as fzn_photo_view's. */
	void answer_binary(int (*answer)(void *ctx, const uint8_t *msg, size_t len, uint8_t *reply, size_t reply_cap,
	                                 size_t *reply_len),
	                   void *ctx);

private:
	void said_rows();
	void read_alone(int row);
	bool mark_all_seen(const QString &matter);
	struct row {
		/* key: the raiser's 16 hex digits; host: the machine it is about, by name; by: the
		 * raiser's name where that is another (sec 2198); about: that machine's own digits. */
		QString key, host, by, subject, level, text, about;
		qint64 since_s;
		bool seen;
		/* THE MATTER, sec 2355: the subject without the machine it ends with. `machines` of a
		 * row that stands for so many, 0 for an alarm by itself; `under` one of an opened one. */
		QString matter = QString();
		int machines = 0;
		bool under = false;
		bool operator==(const row &o) const
		{
			return key == o.key && host == o.host && by == o.by && about == o.about && subject == o.subject && level == o.level && text == o.text
			       && since_s == o.since_s && seen == o.seen && machines == o.machines && under == o.under;
		}
	};
	struct fzn_gui_rpc *m_rpc;
	QTableWidget *m_table;
	QPushButton *m_seen, *m_refresh, *m_each;
	QLabel *m_status;
	QList<row> m_all;  /* every alarm */
	QList<row> m_rows; /* the rows shown: a matter on many machines folded into one */
	QSet<QString> m_open; /* the matters shown machine by machine */
	class fzn_long_work *m_marking;
	QList<row> folded() const;
	void show_rows();
	QString m_alone_on, m_alone; /* the machine asked about, and the words for what it alone has */
	bool m_filling = false;
	/* THE MACHINES' NAMES, asked again only for a machine not asked of
	 * before or after NAMES_KEPT_S (sec 2007): asked at every refresh, a
	 * machine nobody here named cost a request a contact each time. */
	QHash<QString, QString> m_names;
	QSet<QString> m_named_for;
	qint64 m_named_at = 0;
};

#endif /* FZN_GUI_ALARMS_VIEW_H */
