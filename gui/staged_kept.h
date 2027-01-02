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
 * Header-only.
 */
#ifndef FZN_GUI_STAGED_KEPT_H
#define FZN_GUI_STAGED_KEPT_H

#include <QByteArray>
#include <QJsonArray>
#include <QJsonDocument>
#include <QString>
#include <QStringList>

extern "C" {
#include "../local/rpc.h"
#include "../local/rpc_err.h"
}

#define FZN_STAGED_PLACE "files/"

/* THE FILES KEPT FOR `key`, 32 bytes: false where the node did not say, and then nothing may be
 * written over them. A node that keeps none has none. */
inline bool fzn_staged_read(fzn_rpc_t *c, const QByteArray &key, QStringList *out)
{
	const QByteArray place = FZN_STAGED_PLACE + key.toHex();
	QByteArray text(131072, Qt::Uninitialized);
	size_t n = 0;
	const int rc = fzn_rpc_draft_get(c, place.constData(), (size_t)place.size(), text.data(), (size_t)text.size(), &n);

	out->clear();
	if (rc != FZN_RPC_OK)
		return rc != FZN_RPC_ERR_SEND_FAILED && rc != FZN_RPC_ERR_TIMEOUT;
	for (const QJsonValue &v : QJsonDocument::fromJson(text.left((qsizetype)n)).array())
		if (!v.toString().isEmpty())
			*out << v.toString();
	return true;
}

/* `paths` KEPT instead of what was; none, and nothing is. */
inline bool fzn_staged_write(fzn_rpc_t *c, const QByteArray &key, const QStringList &paths)
{
	const QByteArray place = FZN_STAGED_PLACE + key.toHex();
	const QByteArray text = paths.isEmpty() ? QByteArray()
	                                        : QJsonDocument(QJsonArray::fromStringList(paths)).toJson(QJsonDocument::Compact);

	return fzn_rpc_draft_set(c, place.constData(), (size_t)place.size(), text.constData(), (size_t)text.size()) == FZN_RPC_OK;
}

#endif /* FZN_GUI_STAGED_KEPT_H */
