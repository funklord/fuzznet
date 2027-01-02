/*
 * gui/metered_notice.h -- what waits for Wi-Fi, sec 2400.
 *
 * On a connection paid by amount a host moves large files only where a person asked for them.
 * The line here says so where files are listed and where work is: how many wait and how large they
 * are, or that they move all the same since somebody chose so, each with the button for the
 * other. And on a device that others wait for, that they do and since when: what is only there is
 * lost with it, and nobody would look for that in a list.
 *
 * Read from the node (fzn_rpc_metered) at each refresh of the view it stands in, and hidden where
 * there is nothing to say, as by a node from before.
 *
 * Header-only, so a host needs nothing compiled for it. NO Q_OBJECT AND THEREFORE NO moc.
 */
#ifndef FZN_GUI_METERED_NOTICE_H
#define FZN_GUI_METERED_NOTICE_H

#include "notice_line.h"
#include "rpc_ask.h"
#include "size_words.h"

#include <QByteArray>
#include <QDateTime>
#include <QLocale>
#include <QObject>
#include <QString>

#include <functional>

#include <string.h>

/* OTHERS THAT WAIT FOR THIS DEVICE are said after so long: an evening out is no news. */
#define FZN_METERED_LONG_S (3u * 86400u)

/* WHAT THE LINE SAYS of `m`, empty for nothing; `*act` its button's words, `*now` what the button
 * chooses. */
inline QString fzn_metered_words(const fzn_rpc_metered_t &m, QString *act, int *now)
{
	QString words;

	act->clear();
	*now = 0;
	if (m.metered && m.now) {
		words = QObject::tr("Large files move now, though this connection is paid by amount, until it is another.");
		*act = QObject::tr("Wait for Wi-Fi");
	} else if (m.metered && m.waiting) {
		words = m.waiting_bytes ? QObject::tr("%n file(s) wait for Wi-Fi, %1 in all.", nullptr, (int)m.waiting)
		                                  .arg(fzn_size_words(m.waiting_bytes))
		                        : QObject::tr("%n file(s) wait for Wi-Fi.", nullptr, (int)m.waiting);
		*act = QObject::tr("Get them now");
		*now = 1;
	} else if (!m.metered && m.there)
		words = QObject::tr("%n file(s) wait until another device of yours is on Wi-Fi.", nullptr, (int)m.there);
	/* WHAT IS ONLY HERE, sec 2400, by the others' asking: said whatever else is. */
	if (m.metered && m.asked_s >= FZN_METERED_LONG_S) {
		const QDate day = QDateTime::currentDateTime().addSecs(-(qint64)m.asked_s).date();

		words += (words.isEmpty() ? QString() : QStringLiteral(" "))
		         + QObject::tr("Large files on this device have not been copied to your other devices since %1: they wait "
		                       "until it is on Wi-Fi.")
		                   .arg(QLocale().toString(day, QLocale::LongFormat));
		if (act->isEmpty()) {
			*act = QObject::tr("Copy them now");
			*now = 1;
		}
	}
	return words;
}

/* WHETHER THE FILE `root` WAITS, by the node's own list of its work: 1 for this device's
 * connection, 2 for that of the device that has it, 0 it does not. */
inline int fzn_metered_file_waits(fzn_rpc_t *c, const QByteArray &root)
{
	struct looked {
		const QByteArray *root;
		int waits;
	} l = { &root, 0 };
	fzn_rpc_metered_t m;

	if (root.size() != 32 || fzn_rpc_metered(c, &m) != FZN_RPC_OK || (!m.waiting && !m.there))
		return 0;
	(void)fzn_rpc_jobs(c, nullptr, [](void *ctx, const fzn_rpc_job_t *j) {
		auto *at = static_cast<struct looked *>(ctx);

		if (j->has_root && !memcmp(j->root, at->root->constData(), 32))
			at->waits = !strcmp(j->kind, "waiting") ? 1 : !strcmp(j->kind, "waiting-there") ? 2 : 0;
		return at->waits ? 0 : 1;
	}, &l);
	return l.waits;
}

class fzn_metered_line : public fzn_notice_line {
public:
	/* `acted` after a person's choice: the view reads anew. */
	fzn_metered_line(fzn_rpc_t *c, QWidget *parent, std::function<void()> acted = nullptr)
	    : fzn_notice_line(parent), m_c(c), m_acted(std::move(acted))
	{
		setObjectName(QStringLiteral("metered_line"));
		name_dismiss(QObject::tr("Dismiss what is said of files that wait"));
	}

	void refresh()
	{
		fzn_rpc_metered_t m;
		QString act;
		int now = 0;

		const QString words = fzn_rpc_metered(m_c, &m) == FZN_RPC_OK ? fzn_metered_words(m, &act, &now) : QString();

		if (words == m_shown)
			return; /* dismissed, or said already and read by a screen reader once */
		m_shown = words;
		if (act.isEmpty())
			return say(words, true);
		offer(words, act, [this, now]() {
			m_shown.clear();
			if (fzn_rpc_metered_now(m_c, now) != FZN_RPC_OK)
				return say(QObject::tr("Not changed: %1").arg(QString::fromUtf8(m_c->error)));
			refresh();
			if (m_acted)
				m_acted();
		});
	}

private:
	fzn_rpc_t *m_c;
	std::function<void()> m_acted;
	QString m_shown;
};

#endif
