/*
 * WHAT IS TYPED AND NOT SENT, KEPT, sec 1760: a view whose field holds words for
 * one place or another -- a conversation, a note not yet made -- gives this the
 * field to read, says which place it shows and when it is edited, and gets back
 * what was typed there before. The node keeps it (`node/drafts.h`), so it is
 * there after another conversation, a closed window, or Android ending the app
 * behind a person's back, which it tells the app of only by taking it off the
 * screen: kept then at once, and otherwise half a second after the last key.
 *
 * A node that does not answer, or keeps none, costs nothing but that: what was
 * typed is remembered here while the view lives.
 *
 * Header-only, with no Q_OBJECT, so a host needs no moc for it.
 */
#ifndef FZN_GUI_DRAFT_KEEPER_H
#define FZN_GUI_DRAFT_KEEPER_H

#include <QByteArray>
#include <QGuiApplication>
#include <QHash>
#include <QObject>
#include <QString>
#include <QTimer>

#include <functional>

extern "C" {
#include "../local/rpc.h"
#include "../local/rpc_err.h"
}

class fzn_draft_keeper : public QObject {
      public:
	fzn_draft_keeper(fzn_rpc_t *rpc, std::function<QString()> typed, QObject *parent)
	    : QObject(parent), m_rpc(rpc), m_typed(std::move(typed))
	{
		m_soon.setSingleShot(true);
		m_soon.setInterval(500);
		connect(&m_soon, &QTimer::timeout, this, [this]() { keep(); });
		if (qGuiApp) {
			connect(qGuiApp, &QGuiApplication::applicationStateChanged, this, [this](Qt::ApplicationState s) {
				if (s != Qt::ApplicationActive)
					keep();
			});
		}
	}

	/* THE FIELD SHOWS `place` FROM NOW: what it held kept where it was typed,
	 * and what was typed here returned for it. Empty for no place. */
	QString open(const QString &place)
	{
		keep();
		m_place = place;
		m_kept.clear();
		if (place.isEmpty())
			return QString();
		const QByteArray where = place.toUtf8();
		QByteArray text(131072, Qt::Uninitialized);
		size_t n = 0;
		m_kept = fzn_rpc_draft_get(m_rpc, where.constData(), (size_t)where.size(), text.data(),
		                           (size_t)text.size(), &n)
		                         == FZN_RPC_OK
		                 ? QString::fromUtf8(text.constData(), (int)n)
		                 : m_here.value(place);
		return m_kept;
	}

	void edited()
	{
		if (!m_aside)
			m_soon.start();
	}

	void keep()
	{
		m_soon.stop();
		if (m_place.isEmpty() || m_aside)
			return;
		const QString now = m_typed();
		if (now == m_kept)
			return;
		const QByteArray where = m_place.toUtf8(), text = now.toUtf8();
		m_here.insert(m_place, now);
		/* NOT KEPT, it is tried again at the next edit or the next leaving. */
		if (fzn_rpc_draft_set(m_rpc, where.constData(), (size_t)where.size(), text.constData(),
		                      (size_t)text.size())
		    == FZN_RPC_OK)
			m_kept = now;
	}

	/* THE FIELD LENT TO SOMETHING ELSE for a while, a sticker's words: what was
	 * typed is kept first, and returned when the field is given back. */
	void set_aside()
	{
		keep();
		m_aside = true;
	}
	QString take_back()
	{
		m_aside = false;
		return m_here.value(m_place, m_kept);
	}

      private:
	fzn_rpc_t *m_rpc;
	std::function<QString()> m_typed;
	QTimer m_soon;
	QString m_place, m_kept;
	QHash<QString, QString> m_here;
	bool m_aside = false;
};

#endif /* FZN_GUI_DRAFT_KEEPER_H */
