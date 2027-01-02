/*
 * gui/staged_kept.h -- THE FILES CHOSEN AND NOT SENT YET, as the node keeps them, sec 2320:
 * their paths, beside what is typed to the same conversation and in the same store
 * (`node/drafts.h`), so that a window closed with a photograph ready to go has it there when it
 * is opened again. The paths alone: a copy would be a second photograph on the disk, kept by
 * nobody who knows when it is over.
 *
 * A place is `files/` and the contact's key or the group's id in hex, as what is typed is at
 * `chat/` and the same (sec 2162).
 *
 * A FILE A WINDOW MADE, or a host made for it, goes with that window: it is kept with the name of a
 * lock the window holds, so that another window neither shows it nor takes it out of the list
 * while it is somebody's, and finds it there no more, and says so, once it is nobody's.
 *
 * Header-only.
 */
#ifndef FZN_GUI_STAGED_KEPT_H
#define FZN_GUI_STAGED_KEPT_H

#include <QByteArray>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLockFile>
#include <QString>
#include <QStringList>
#include <QTemporaryDir>
#include <QVector>

extern "C" {
#include "../local/rpc.h"
#include "../local/rpc_err.h"
}

#define FZN_STAGED_PLACE "files/"

struct fzn_staged_file {
	QString path;
	QString by; /* the lock of the window it goes with; empty for a file of the person's own */

	bool operator==(const fzn_staged_file &o) const { return path == o.path && by == o.by; }
};

/* HELD WHILE A WINDOW LIVES. By the process and not by its age: one killed holds nothing, and what
 * it made is then the next window's to offer. */
class fzn_staged_hold {
      public:
	fzn_staged_hold() : m_lock(m_dir.filePath(QStringLiteral("window")))
	{
		m_lock.setStaleLockTime(0);
		(void)m_lock.tryLock(0);
	}
	QString name() const { return m_lock.fileName(); }
	static bool held(const QString &name)
	{
		QLockFile other(name);

		other.setStaleLockTime(0);
		return !other.tryLock(0) && other.error() == QLockFile::LockFailedError;
	}

      private:
	QTemporaryDir m_dir;
	QLockFile m_lock;
};

/* THE FILES KEPT FOR `key`, 32 bytes: 1 where the node said, 0 where it was silent, -1 where it
 * refused or what it said does not read; and but for 1 nothing may be written over them, nor be taken
 * to have gone. A node too old to keep any has none. */
inline int fzn_staged_read(fzn_rpc_t *c, const QByteArray &key, QVector<fzn_staged_file> *out)
{
	const QByteArray place = FZN_STAGED_PLACE + key.toHex();
	QByteArray text(131072, Qt::Uninitialized);
	size_t n = 0;
	const int rc = fzn_rpc_draft_get(c, place.constData(), (size_t)place.size(), text.data(), (size_t)text.size(), &n);

	out->clear();
	if (rc != FZN_RPC_OK)
		return rc == FZN_RPC_ERR_UNKNOWN_MSG_TYPE || rc == FZN_RPC_ERR_MALFORMED   ? 1
		       : rc == FZN_RPC_ERR_SEND_FAILED || rc == FZN_RPC_ERR_TIMEOUT ? 0 : -1;
	if (!n)
		return 1;
	const QJsonDocument kept = QJsonDocument::fromJson(text.left((qsizetype)n));
	if (!kept.isArray())
		return -1;
	for (const QJsonValue &v : kept.array()) {
		const QJsonObject made = v.toObject();
		const fzn_staged_file f = { v.isString() ? v.toString() : made.value(QLatin1String("path")).toString(),
			                    made.value(QLatin1String("by")).toString() };

		if (!f.path.isEmpty())
			*out << f;
	}
	return 1;
}

/* `files` KEPT instead of what was; none, and nothing is. What the client says of it: one that
 * failed for silence is for its caller to try again, as the list would offer what was sent. */
inline int fzn_staged_write(fzn_rpc_t *c, const QByteArray &key, const QVector<fzn_staged_file> &files)
{
	const QByteArray place = FZN_STAGED_PLACE + key.toHex();
	QJsonArray all;

	for (const fzn_staged_file &f : files)
		if (f.by.isEmpty())
			all << f.path;
		else
			all << QJsonObject({ { QStringLiteral("path"), f.path }, { QStringLiteral("by"), f.by } });
	const QByteArray text = all.isEmpty() ? QByteArray() : QJsonDocument(all).toJson(QJsonDocument::Compact);

	return fzn_rpc_draft_set(c, place.constData(), (size_t)place.size(), text.constData(), (size_t)text.size());
}

#endif /* FZN_GUI_STAGED_KEPT_H */
