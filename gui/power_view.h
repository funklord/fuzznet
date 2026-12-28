/*
 * TOLD WHO HAS A SAY, as a widget: fuzznet sec 1874. Each device let in or taken out, each
 * put in charge or no more and each rule made or ended, by which device of this person's
 * and when -- "kitchen let in tablet" -- until they say they know of it.
 *
 * WHAT IS NEW IS SHOWN, with one button for all of it; what was known already only where it
 * is asked for. Nothing here is an alarm: on an ordinary day it is the person's own doing on
 * another device. What to do where it was not is said beneath.
 *
 * refresh() is one `list power` and the names, cheap enough for a host to call on every
 * `power` event. NO Q_OBJECT AND THEREFORE NO moc.
 */
#ifndef FZN_GUI_POWER_VIEW_H
#define FZN_GUI_POWER_VIEW_H

#include "notebook_view.h"

#include <QString>
#include <QStringList>
#include <QWidget>

class QCheckBox;
class QLabel;
class QListWidget;
class QPushButton;
struct fzn_gui_rpc;

/* THE LINE FOR A HOST'S NOTICE BAR (gui/notice_line.h), asked on every `power` event: empty
 * with nothing new, the one change said whole, or how many and the last. A host offers it
 * with the action "Show it". */
QString fzn_power_notice(fzn_notebook_view_ask_t ask, void *ask_ctx);
/* THE SAME, AND WHETHER THE NODE ANSWERED, sec 2162, as fzn_clock_notice_read:
 * `*text` is empty either way, and only where it answered is that none; else a
 * host keeps up what it shows. */
bool fzn_power_notice_read(fzn_notebook_view_ask_t ask, void *ask_ctx, QString *text);

class fzn_power_view : public QWidget {
public:
	fzn_power_view(fzn_notebook_view_ask_t ask, void *ask_ctx, QWidget *parent = nullptr);
	~fzn_power_view() override;

	/* Ask for every change and show them. Whether the node answered. */
	bool refresh();
	/* WHAT A PERSON DOES, public because a headless test cannot click: they know of all that
	 * is shown; and the earlier ones, shown or not. */
	bool known();
	void show_earlier(bool on);

	int count() const { return m_all.size(); } /* changes there are, new or not */
	int unseen() const { return m_unseen; }
	QStringList rows() const; /* as shown */
	QString status() const;

private:
	struct change {
		QString text;
		bool seen;
	};
	void fill();

	struct fzn_gui_rpc *m_rpc;
	QList<change> m_all;
	int m_unseen = 0;
	quint64 m_newest = 0;
	QLabel *m_title, *m_advice, *m_status;
	QListWidget *m_rows;
	QPushButton *m_known;
	QCheckBox *m_earlier;
};

#endif /* FZN_GUI_POWER_VIEW_H */
