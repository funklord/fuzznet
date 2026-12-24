/*
 * gui/announce.h -- what a view says, said to a screen reader too
 * (fuzzypickles' walk with keys and a screen reader, 2026-12-24).
 *
 * No view in gui/ raised an accessibility event, so what a notice line said,
 * the answer to an act, a failure and a message arriving in the open
 * conversation were all silent to somebody who cannot see them appear.
 * qtkit_notice_bar raises QAccessible::Alert as its text is set, and is
 * heard; these do the same.
 *
 * `fzn_announce(w)` raises it on `w`, whose accessible name is what is read.
 * `fzn_announce_changes(line)` watches a view's answer line: its words are
 * announced once they have stood FZN_ANNOUNCE_SETTLE_MS unchanged, so a
 * progress line moving on every step is heard when it settles, not at each
 * step, and words that do not change are said once. A line is seen to
 * change as it is painted, so a line nobody can see -- its view hidden --
 * says nothing either.
 *
 * Header-only, with no Q_OBJECT.
 */
#ifndef FZN_GUI_ANNOUNCE_H
#define FZN_GUI_ANNOUNCE_H

#include <QAccessible>
#include <QEvent>
#include <QLabel>
#include <QObject>
#include <QString>
#include <QTimer>

#define FZN_ANNOUNCE_SETTLE_MS 400
/* SET ON A LINE that is watched already. */
#define FZN_ANNOUNCED "fzn_announced"

/* `child` the index of an item of `w`'s, or -1 for `w` itself. */
inline void fzn_announce(QObject *w, int child = -1)
{
	QAccessibleEvent alert(w, QAccessible::Alert);

	if (child >= 0)
		alert.setChild(child);
	QAccessible::updateAccessibility(&alert);
}

class fzn_announcer : public QObject {
public:
	explicit fzn_announcer(QLabel *line) : QObject(line), m_line(line), m_seen(line->text()), m_said(m_seen)
	{
		m_wait.setSingleShot(true);
		m_wait.setInterval(FZN_ANNOUNCE_SETTLE_MS);
		QObject::connect(&m_wait, &QTimer::timeout, this, [this]() { settled(); });
		line->installEventFilter(this);
	}

	bool eventFilter(QObject *, QEvent *event) override
	{
		if (event->type() == QEvent::Paint && m_line->text() != m_seen) {
			m_seen = m_line->text();
			m_wait.start();
		}
		return false;
	}

private:
	void settled()
	{
		const QString now = m_line->text();

		if (now != m_seen)
			return;
		if (now == m_said)
			return;
		m_said = now;
		if (now.isEmpty() || !m_line->isVisible())
			return;
		fzn_announce(m_line);
	}

	QLabel *m_line;
	QTimer m_wait;
	QString m_seen, m_said;
};

inline void fzn_announce_changes(QLabel *line)
{
	if (!line || line->property(FZN_ANNOUNCED).toBool())
		return;
	line->setProperty(FZN_ANNOUNCED, true);
	new fzn_announcer(line);
}

#endif /* FZN_GUI_ANNOUNCE_H */
