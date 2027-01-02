/*
 * gui/call_going.h -- a call that goes on without this person, sec 2350: one they missed,
 * turned down, left or dropped out of, or their group's while they were away. A line over the
 * conversation it belongs to says so, with a button to join it.
 *
 * JOINING ENDS WHAT THEY ARE IN, as Answer does (sec 1997): the call they are in goes on for
 * the others where it is one of several, and ends where it is of two.
 *
 * Header-only, with no Q_OBJECT.
 */
#ifndef FZN_GUI_CALL_GOING_H
#define FZN_GUI_CALL_GOING_H

#include "clock_words.h"
#include "compact.h"
#include "plain_label.h"
#include "rpc_ask.h"

#include <QByteArray>
#include <QHBoxLayout>
#include <QLabel>
#include <QPushButton>
#include <QString>
#include <QStringList>
#include <QWidget>

#include <string.h>

/* OUT OF THE CALL `id`: left where it goes on for the others, else ended. A node from before
 * knows only the second, and refuses the first. ONE THAT DOES NOT ANSWER is asked to leave again and
 * never to hang up: the leaving may have been done, and then a hang-up ends it for everybody. */
static inline bool fzn_call_let_go(fzn_rpc_t *c, const char *id)
{
	int rc = fzn_rpc_call_leave(c, id);

	if (rc == FZN_RPC_ERR_SEND_FAILED || rc == FZN_RPC_ERR_TIMEOUT)
		rc = fzn_rpc_call_leave(c, id);
	if (rc == FZN_RPC_OK || rc == FZN_RPC_ERR_SEND_FAILED || rc == FZN_RPC_ERR_TIMEOUT)
		return rc == FZN_RPC_OK;
	return fzn_rpc_respond(c, id, "hangup") == FZN_RPC_OK;
}

/* INTO THE CALL `id`, and out of every other up or ringing out: those, by id, in `*ended`. False
 * where the node refused, every other call then as it was. */
static inline bool fzn_call_join(fzn_rpc_t *c, const char *id, QStringList *ended)
{
	fzn_rpc_entry_t live[FZN_RPC_CALLS_MAX];
	size_t n = 0;

	if (fzn_rpc_calls(c, live, FZN_RPC_CALLS_MAX, &n) != FZN_RPC_OK)
		n = 0;
	if (fzn_rpc_respond(c, id, "answer") != FZN_RPC_OK)
		return false;
	for (size_t i = 0; i < n; i++)
		if (strcmp(live[i].id, id) != 0 && live[i].state != FZN_RPC_RINGING_IN && fzn_call_let_go(c, live[i].id) && ended)
			*ended << QString::fromLatin1(live[i].id);
	return true;
}

/* HOW MANY ARE IN IT AND FOR HOW LONG. */
static inline QString fzn_call_going_words(const fzn_rpc_call_standing_t &s)
{
	return QObject::tr("%n in it, %1", nullptr, s.in).arg(fzn_clock_words(s.seconds));
}

class fzn_call_going : public QWidget {
public:
	fzn_call_going(fzn_notebook_view_ask_t ask, void *ask_ctx, QWidget *parent) : QWidget(parent)
	{
		auto *row = new QHBoxLayout(this);

		fzn_gui_rpc_init(&m_rpc, ask, ask_ctx);
		fzn_no_margins(row);
		m_said = fzn_plain_label(this);
		m_said->setObjectName(QStringLiteral("call_going"));
		m_said->setWordWrap(true);
		m_join = new QPushButton(tr("Join"), this);
		m_join->setObjectName(QStringLiteral("call_going_join"));
		m_join->setAccessibleName(tr("Join the call under way"));
		row->addWidget(m_said, 1);
		row->addWidget(m_join);
		connect(m_join, &QPushButton::clicked, this, [this] { (void)join(); });
		hide();
	}

	/* THE CONVERSATION WITH `key`, a contact's or a group's id: the call of it that goes on. */
	void look(const QByteArray &key, bool group)
	{
		fzn_rpc_call_standing_t on[FZN_RPC_CALLS_MAX];
		size_t n = 0;
		const QString was = m_id;

		if (key != m_key)
			m_refused.clear();
		m_key = key;
		m_id.clear();
		if (!fzn_gui_is_key(key) || fzn_rpc_call_standing(&m_rpc.c, on, FZN_RPC_CALLS_MAX, &n) != FZN_RPC_OK)
			n = 0;
		for (size_t i = 0; i < n && m_id.isEmpty(); i++) {
			const fzn_rpc_call_standing_t &s = on[i];

			/* A GROUP'S IS THE GROUP'S, not the conversation's with whoever rang it. */
			if (group ? !s.has_group || memcmp(s.group, key.constData(), 32) != 0
			          : s.has_group || !s.has_user || memcmp(s.user, key.constData(), 32) != 0)
				continue;
			m_id = QString::fromLatin1(s.id);
			m_said->setText((m_refused.isEmpty() ? QString() : m_refused + QLatin1Char(' '))
			                + tr("A call is under way: %1.").arg(fzn_call_going_words(s)));
		}
		if (m_id != was)
			m_refused.clear();
		setVisible(!m_id.isEmpty());
	}

	bool join()
	{
		const QByteArray id = m_id.toLatin1();

		if (id.isEmpty())
			return false;
		if (fzn_call_join(&m_rpc.c, id.constData(), nullptr)) {
			m_id.clear();
			hide();
			if (joined)
				joined();
			return true;
		}
		m_refused = tr("Could not join the call: %1.")
		                    .arg(fzn_gui_rpc_unanswered(&m_rpc) || !m_rpc.c.error[0] ? tr("the node did not answer")
		                                                                          : QString::fromUtf8(m_rpc.c.error));
		m_said->setText(m_refused);
		return false;
	}
	/* Told as it is joined, for a host to show the call at once. */
	std::function<void()> joined;
	QString said() const { return isHidden() ? QString() : m_said->text(); }
	QPushButton *button() const { return m_join; }

private:
	fzn_gui_rpc m_rpc;
	QByteArray m_key;
	QString m_id, m_refused;
	QLabel *m_said;
	QPushButton *m_join;
};

#endif /* FZN_GUI_CALL_GOING_H */
