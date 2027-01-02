/*
 * gui/fetch_watch.h -- a file asked for from another device, followed until it is
 * here, sec 2205.
 *
 * "Get it" said that it was asked for, and nothing after: not that it had come, not
 * how far it was, and not that nothing came at all because the one device having it
 * was off. fzn_fetch_watch asks the node every second how much of the file is here
 * and says what changed: how far, that it is here, why it stopped, and once, after a
 * quarter of a minute with nothing, on which devices it is.
 *
 * And fzn_holder_names, who has a file, by the names this user gave their devices.
 *
 * Header-only, so a host needs nothing compiled for it.
 */
#ifndef FZN_GUI_FETCH_WATCH_H
#define FZN_GUI_FETCH_WATCH_H

#include "own_way.h"
#include "../local/rpc.h"
#include "../local/rpc_err.h"
#include "rpc_ask.h" /* fzn_gui_sibling_list */

#include <QByteArray>
#include <QElapsedTimer>
#include <QObject>
#include <QString>
#include <QStringList>
#include <QTimer>

#include <functional>

#include <string.h>

#define FZN_FETCH_LOOK_MS 1000
/* Once its silence is said, looked at this seldom: its device may be off for days. */
#define FZN_FETCH_LOOK_SELDOM_MS 10000
#define FZN_FETCH_SILENT_MS 15000

/* THE OTHER DEVICES HAVING `root`, sixteen named at most and how many more; `*here`
 * whether this one says it has it. Empty where the node does not know. */
inline QStringList fzn_holder_names(fzn_rpc_t *c, const QByteArray &root, int *here = nullptr)
{
	uint8_t prefix[16][8];
	size_t n = 0, total = 0;
	int claimed_here = 0;
	QStringList names;

	if (root.size() != 32
	    || fzn_rpc_library_holders(c, (const uint8_t *)root.constData(), prefix, 16, &n, &total, &claimed_here)
	               != FZN_RPC_OK)
		return names;
	fzn_gui_siblings siblings;
	const bool known = fzn_gui_sibling_list(c, &siblings) == FZN_RPC_OK;

	for (size_t i = 0; i < n; i++) {
		QString name;

		for (size_t k = 0; known && k < siblings.count && name.isEmpty(); k++)
			if (!memcmp(siblings.entries[k].host_pubkey, prefix[i], 8))
				name = QString::fromUtf8(siblings.entries[k].name, (int)siblings.entries[k].name_len);
		names << (name.isEmpty() ? QObject::tr("a host %1").arg(QString::fromLatin1(
		                                   QByteArray((const char *)prefix[i], 4).toHex()))
		                         : name);
	}
	const size_t listed = n + (claimed_here ? 1u : 0u);
	if (total > listed)
		names << QObject::tr("%n more", nullptr, (int)(total - listed));
	if (here)
		*here = claimed_here;
	return names;
}

class fzn_fetch_watch : public QObject {
public:
	/* FAR is a line that passes, SILENT that nothing comes; the others end it. */
	enum kind { FAR, SILENT, ARRIVED, STOPPED };

	fzn_fetch_watch(QObject *owner, fzn_rpc_t *c, std::function<void(kind, const QString &line)> said)
	    : QObject(owner), m_c(c), m_said(std::move(said))
	{
		QObject::connect(&m_timer, &QTimer::timeout, this, [this]() { look(); });
	}

	void follow(const QByteArray &root, const QString &name)
	{
		m_root = root;
		m_name = name;
		m_held = 0;
		m_told = false;
		m_still.start();
		m_timer.start(FZN_FETCH_LOOK_MS);
	}

	bool following() const { return !m_root.isEmpty(); }
	void set_silence(int ms) { m_silence = ms; } /* a test's */

	void look()
	{
		fzn_rpc_blob_status_resp_t v;

		memset(&v, 0, sizeof v);
		if (!following() || fzn_rpc_blob_status(m_c, (const uint8_t *)m_root.constData(), &v) != FZN_RPC_OK)
			return;
		if (v.known && v.complete)
			return end(ARRIVED, tr("%1 is here.").arg(fzn_own_way(m_name)));
		if (v.known && v.why[0])
			return end(STOPPED, tr("Getting %1 has stopped: %2").arg(fzn_own_way(m_name), QString::fromUtf8(v.why)));
		if (v.leaves_held != m_held) {
			m_held = v.leaves_held;
			m_still.restart();
			m_told = false;
			m_timer.start(FZN_FETCH_LOOK_MS);
			m_said(FAR, tr("Getting %1: %2%...").arg(fzn_own_way(m_name)).arg(v.leaf_count ? m_held * 100u / v.leaf_count : 0u));
			return;
		}
		if (m_told || m_still.elapsed() < m_silence)
			return;
		m_told = true;
		m_timer.start(FZN_FETCH_LOOK_SELDOM_MS);
		const QStringList names = fzn_holder_names(m_c, m_root);
		m_said(SILENT, names.isEmpty()
		                       ? tr("Nothing of %1 has come, and no other device of yours is known to have it.").arg(fzn_own_way(m_name))
		                       : tr("Nothing of %1 is coming. It is on %2, and comes once such a device can be reached.")
		                                 .arg(fzn_own_way(m_name), fzn_own_ways(names).join(QStringLiteral(", "))));
	}

private:
	void end(kind k, const QString &line)
	{
		m_timer.stop();
		m_root.clear();
		m_said(k, line);
	}

	fzn_rpc_t *m_c;
	std::function<void(kind, const QString &)> m_said;
	QTimer m_timer;
	QByteArray m_root;
	QString m_name;
	uint64_t m_held = 0;
	bool m_told = false;
	int m_silence = FZN_FETCH_SILENT_MS;
	QElapsedTimer m_still;
};

#endif
