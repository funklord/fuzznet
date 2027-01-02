/*
 * WHAT IS TYPED AND NOT SENT, KEPT, sec 1760: a view whose field holds words for
 * one place or another -- a conversation, a note not yet made -- gives this the
 * field to read, says which place it shows and when it is edited, and gets back
 * what was typed there before. The node keeps it (`node/drafts.h`), so it is
 * there after another conversation, a closed window, or Android ending the app
 * behind a person's back, which it tells the app of only by taking it off the
 * screen: kept then at once, and otherwise half a second after the last key.
 *
 * A node that keeps none costs nothing but that: what was typed is remembered
 * here while the view lives. One that does not answer is asked again: a draft
 * it did not say is read before anything is written over it, and what it did
 * not take is given it on a clock and at every leaving.
 *
 * A PLACE NOT KNOWN YET, sec 2162: a conversation is kept by its key, and one
 * whose key the node has not said is given as `?` and any words. Nothing is
 * written there: it is held here until `on_resolve` names the place.
 *
 * Header-only, with no Q_OBJECT, so a host needs no moc for it.
 */
#ifndef FZN_GUI_DRAFT_KEEPER_H
#define FZN_GUI_DRAFT_KEEPER_H

#include <QByteArray>
#include <QGuiApplication>
#include <QHash>
#include <QObject>
#include <QSet>
#include <QString>
#include <QStringList>
#include <QTimer>

#include <functional>

extern "C" {
#include "../local/rpc.h"
#include "../local/rpc_err.h"
}

class fzn_draft_keeper : public QObject {
      public:
	/* `typed` reads the field; `put`, where given, writes it, for what the
	 * node turns out to have had while the field was shown without it. */
	fzn_draft_keeper(fzn_rpc_t *rpc, std::function<QString()> typed, QObject *parent,
	                 std::function<void(const QString &)> put = nullptr)
	    : QObject(parent), m_rpc(rpc), m_typed(std::move(typed)), m_put(std::move(put))
	{
		m_soon.setSingleShot(true);
		m_soon.setInterval(500);
		connect(&m_soon, &QTimer::timeout, this, [this]() { keep(); });
		m_again.setSingleShot(true);
		m_again.setInterval(15000);
		connect(&m_again, &QTimer::timeout, this, [this]() { keep(); });
		if (qGuiApp) {
			connect(qGuiApp, &QGuiApplication::applicationStateChanged, this, [this](Qt::ApplicationState s) {
				if (s != Qt::ApplicationActive)
					keep();
			});
		}
	}

	/* THE FIELD SHOWS `place` FROM NOW: what it held kept where it was typed,
	 * and what was typed here returned for it. Empty for no place.
	 *
	 * A NODE THAT DID NOT ANSWER may have a draft there all the same -- begun
	 * on another device, or before this window: the place is remembered as
	 * unread, what this window had is shown, and the node is asked again
	 * before anything is written over it (give).
	 *
	 * `before` is where an older build kept the same words (sec 2162): taken
	 * over into `place` once, and removed there. */
	QString open(const QString &place, const QString &before = QString())
	{
		keep();
		m_place = place;
		if (!before.isEmpty())
			m_before.insert(place, before);
		if (place.isEmpty())
			return QString();
		if (m_unkept.contains(place))
			return m_here.value(place);
		QString had;
		/* A `?` PLACE is as one that did not answer. */
		const int rc = place.startsWith(QLatin1Char('?')) ? FZN_RPC_ERR_SEND_FAILED : read_all(place, &had);
		if (rc == FZN_RPC_OK) {
			m_unread.remove(place);
			m_tried.remove(place);
			m_given.insert(place, had);
			m_here.insert(place, had);
			return had;
		}
		if (rc == FZN_RPC_ERR_SEND_FAILED || rc == FZN_RPC_ERR_TIMEOUT) {
			m_unread.insert(place, m_here.value(place));
			m_again.start();
		} else {
			/* KEEPS NONE: what was typed is remembered here alone. */
			m_given.insert(place, m_here.value(place));
		}
		return m_here.value(place);
	}

	void edited()
	{
		if (!m_aside)
			m_soon.start();
	}

	/* WHAT WAS TYPED, given to the node: the field's, and every place's held
	 * here that the node has not had. Where the node does not answer, tried
	 * again on a clock while anything is held, and at the next leaving. */
	void keep()
	{
		m_soon.stop();
		m_again.stop();
		if (!m_place.isEmpty() && !m_aside) {
			const QString now = m_typed();
			const QString base = m_unread.contains(m_place) ? m_unread.value(m_place) : m_given.value(m_place);

			m_here.insert(m_place, now);
			if (now != base || m_tried.contains(m_place))
				m_unkept.insert(m_place);
			else
				m_unkept.remove(m_place);
		}
		QStringList places(m_unkept.begin(), m_unkept.end());
		if (!m_place.isEmpty() && m_unread.contains(m_place) && !m_unkept.contains(m_place))
			places.prepend(m_place);
		for (const QString &p : places) {
			/* SILENT: the rest wait for the clock rather than each wait as long. */
			if (!give(p))
				break;
		}
		if (!m_unkept.isEmpty() || (!m_place.isEmpty() && m_unread.contains(m_place)))
			m_again.start();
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
		return m_here.value(m_place);
	}

	/* WHERE A `?` PLACE IS, asked when it is to be kept: the place, and where an
	 * older build kept it in `*before`; empty while that is not known. */
	void on_resolve(std::function<QString(const QString &place, QString *before)> resolve) { m_resolve = std::move(resolve); }
	/* WHETHER ANOTHER WINDOW MAY HAVE WRITTEN HERE, sec 2420: what the node has is read before
	 * it is written over, and where it is not what this one had, what was typed here is put
	 * after it -- a line begun in one window went as a letter was typed in the other. For one
	 * line of words: a whole text, edited in two places, cannot be put after itself. */
	void set_written_elsewhere(bool may) { m_elsewhere = may; }
	/* HOW OFTEN WHAT IS HELD IS TRIED AGAIN, 15 s unless a test says. */
	void set_again_ms(int ms) { m_again.setInterval(ms); }
	/* Whether the node did not say what was typed in the place shown. */
	bool unread() const { return m_unread.contains(m_place); }
	/* Whether anything typed is held here and not yet the node's. */
	bool holding() const { return !m_unkept.isEmpty(); }

	/* WHAT WAS TYPED AFTER A DRAFT NOT READ, put after the draft: `shown` was
	 * in the field when it opened, `now` is there now, `had` is what the node
	 * had. Nothing of either is lost; nothing is put in twice. */
	static QString after(const QString &had, const QString &shown, const QString &now)
	{
		if (had.isEmpty() || had == shown || had == now)
			return now;
		const QString since = now.startsWith(shown) ? now.mid(shown.size()) : now;
		if (since.isEmpty())
			return had;
		if (had.back().isSpace() || since.front().isSpace())
			return had + since;
		return had + (had.contains(QLatin1Char('\n')) || since.contains(QLatin1Char('\n')) ? QLatin1Char('\n')
		                                                                                    : QLatin1Char(' '))
		       + since;
	}

      private:
	int read(const QString &place, QString *had)
	{
		const QByteArray where = place.toUtf8();
		QByteArray text(131072, Qt::Uninitialized);
		size_t n = 0;
		const int rc = fzn_rpc_draft_get(m_rpc, where.constData(), (size_t)where.size(), text.data(),
		                                 (size_t)text.size(), &n);
		if (rc == FZN_RPC_OK)
			*had = QString::fromUtf8(text.constData(), (int)n);
		return rc;
	}

	/* A PLACE'S, with what an older build kept elsewhere put before it, once
	 * (sec 2162): written where it belongs first, and only then removed. */
	int read_all(const QString &place, QString *had)
	{
		const int rc = read(place, had);
		const QString before = m_before.value(place);
		QString was;

		if (rc != FZN_RPC_OK || before.isEmpty())
			return rc;
		const int old = read(before, &was);
		if (old == FZN_RPC_ERR_SEND_FAILED || old == FZN_RPC_ERR_TIMEOUT)
			return FZN_RPC_OK;
		if (old == FZN_RPC_OK && !was.isEmpty()) {
			const QString both = after(was, QString(), *had);

			if (write(place, both) != FZN_RPC_OK)
				return FZN_RPC_OK;
			*had = both;
			(void)write(before, QString());
		}
		m_before.remove(place);
		return FZN_RPC_OK;
	}
	int write(const QString &place, const QString &text)
	{
		const QByteArray where = place.toUtf8(), bytes = text.toUtf8();

		return fzn_rpc_draft_set(m_rpc, where.constData(), (size_t)where.size(), bytes.constData(), (size_t)bytes.size());
	}

	/* A PLACE THAT WAS NOT KNOWN, known now: what is held for it goes there, to
	 * be read before it is written as any place that did not answer is. Its
	 * name, or `p` while it is still not known. */
	QString resolved(const QString &p)
	{
		QString before;
		const QString is = m_resolve ? m_resolve(p, &before) : QString();

		if (is.isEmpty())
			return p;
		const QString text = m_here.take(p);
		m_unread.insert(is, m_unread.take(p));
		/* SOMETHING IS HELD FOR IT ALREADY, from under another name. */
		m_here.insert(is, m_unkept.contains(is) ? after(m_here.value(is), QString(), text) : text);
		if (m_unkept.remove(p))
			m_unkept.insert(is);
		if (!before.isEmpty())
			m_before.insert(is, before);
		if (m_place == p)
			m_place = is;
		return is;
	}

	/* ONE PLACE'S, read first where it was not: false where the node did not
	 * answer, which leaves it held. A refusal is final: kept here alone. */
	bool give(const QString &place)
	{
		const QString p = place.startsWith(QLatin1Char('?')) ? resolved(place) : place;

		if (p.startsWith(QLatin1Char('?')))
			return true;
		QString text = m_here.value(p);
		if (m_unread.contains(p)) {
			QString had;
			const int rc = read_all(p, &had);
			if (rc == FZN_RPC_ERR_SEND_FAILED || rc == FZN_RPC_ERR_TIMEOUT)
				return false;
			const QString shown = m_unread.take(p);
			if (rc != FZN_RPC_OK) {
				m_given.insert(p, text);
				m_unkept.remove(p);
				return true;
			}
			m_given.insert(p, had);
			const QString both = after(had, shown, text);
			if (both != text) {
				text = both;
				m_here.insert(p, text);
				if (p == m_place && !m_aside && m_put)
					m_put(text);
			}
		}
		if (text == m_given.value(p) && !m_tried.contains(p)) {
			m_unkept.remove(p);
			return true;
		}
		if (m_elsewhere) {
			const QString was = m_given.value(p);
			QString had;
			const int rc = read(p, &had);

			if (rc == FZN_RPC_ERR_SEND_FAILED || rc == FZN_RPC_ERR_TIMEOUT)
				return false;
			/* NOT WHAT THIS ONE WROTE and was not answered for: corrected since, or sent, it
			 * came back beside what it was corrected to. */
			const bool elsewhere = rc == FZN_RPC_OK && had != was && !m_tried.value(p).contains(had);
			/* NOTHING IS TYPED HERE ANY MORE, as the line was sent: the other window's words stay
			 * where they are, and do not come into this field to be sent from it. */
			if (elsewhere && text.isEmpty()) {
				m_given.insert(p, text);
				m_tried.remove(p);
				m_unkept.remove(p);
				return true;
			}
			/* NOT WHERE THE WORDS HERE HOLD THEM ALL. */
			if (elsewhere && !text.contains(had)) {
				const QString both = after(had, was, text);

				if (both != text) {
					text = both;
					m_here.insert(p, text);
					if (p == m_place && !m_aside && m_put)
						m_put(text);
				}
			}
		}
		const int rc = write(p, text);
		if (rc == FZN_RPC_ERR_SEND_FAILED || rc == FZN_RPC_ERR_TIMEOUT) {
			if (!m_tried.value(p).contains(text))
				m_tried[p] << text;
			return false;
		}
		m_tried.remove(p);
		m_given.insert(p, text);
		m_unkept.remove(p);
		return true;
	}

	fzn_rpc_t *m_rpc;
	std::function<QString()> m_typed;
	std::function<void(const QString &)> m_put;
	QTimer m_soon, m_again;
	QString m_place;
	/* What was typed, by place; what the node is known to have; where the
	 * node was not read, with what the field was given then; what it has not
	 * had. */
	QHash<QString, QString> m_here, m_given, m_unread;
	/* What was written and not answered for, which the node may have all the same. */
	QHash<QString, QStringList> m_tried;
	/* Where an older build kept a place's, not yet taken over. */
	QHash<QString, QString> m_before;
	std::function<QString(const QString &, QString *)> m_resolve;
	QSet<QString> m_unkept;
	bool m_aside = false;
	bool m_elsewhere = false;
};

#endif /* FZN_GUI_DRAFT_KEEPER_H */
