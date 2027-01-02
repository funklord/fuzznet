/*
 * gui/conversation_export.h -- a conversation written out to a file as
 * text: sec 1991.
 *
 * fuzzypickles (20261223T2011Z): a person who wanted a conversation kept
 * outside the program -- for a record, or to send to somebody -- had no
 * way but to copy it line by line. The node writes it
 * (`fzn_rpc_message_export`, `get message WHO export PATH`): each line with
 * who wrote it and when, a file by its name and size. A view asks where,
 * and says what was written.
 *
 * WHERE THE NODE CANNOT WRITE -- a phone's content:// target, or a file a
 * dialog has just offered to replace, which the node writes only new --
 * the node writes a staged copy and it is copied out (`staged_file.h`).
 *
 * Header-only, as the conversation view and the conversations list both
 * offer it.
 */
#ifndef FZN_GUI_CONVERSATION_EXPORT_H
#define FZN_GUI_CONVERSATION_EXPORT_H

#include "conversation_name.h"
#include "rpc_ask.h"
#include "size_words.h"
#include "staged_file.h"
#include "own_way.h"

#include <QFileDialog>
#include <QObject>
#include <QString>
#include <QTemporaryFile>
#include <QWidget>

#include <stdint.h>

/* The entry's words, the same in every view. */
inline QString fzn_export_words() { return QObject::tr("Save the conversation as text..."); }

/* A NAME TO OFFER for the file: the conversation's, as the person reads it. */
inline QString fzn_export_name(const QString &conversation)
{
	QString name = fzn_conversation_called(conversation);
	name.replace(QLatin1Char('/'), QLatin1Char('-'));
	return QObject::tr("Conversation with %1.txt").arg(name);
}

/* `conversation` -- NAME or @GROUP, to say; asked for as `who`, by its key where that is
 * known, since a file dialog stands open while a name changes hands -- written to `where`, or where the
 * person chooses when it is empty (`parent` the dialog's). What to say, in
 * `said`, and whether it was written; nothing said where no place was
 * chosen. */
inline bool fzn_conversation_export(fzn_gui_rpc *rpc, QWidget *parent, const QString &conversation,
                                    const QByteArray &who, const QString &where_asked, QString *said)
{
	QString where = where_asked;
	said->clear();
	if (conversation.isEmpty())
		return false;
	if (where.isEmpty())
		where = QFileDialog::getSaveFileName(parent, fzn_export_words(), fzn_export_name(conversation));
	if (where.isEmpty())
		return false;
	QTemporaryFile staged(fzn_staged_template("export"));
	const QString node_path = fzn_stage_out(where, staged);
	if (node_path.isEmpty()) {
		*said = QObject::tr("%1 could not be written: %2").arg(fzn_own_way(fzn_picked_shown(where)), staged.errorString());
		return false;
	}
	const QByteArray path = node_path.toUtf8();
	size_t lines = 0;
	uint64_t bytes = 0;
	if (fzn_rpc_message_export(&rpc->c, who.constData(), (size_t)who.size(), path.constData(), (size_t)path.size(),
	                           &lines, &bytes)
	    != FZN_RPC_OK) {
		*said = QObject::tr("The conversation was not written out: %1")
		                .arg(fzn_gui_by_name(QString::fromUtf8(fzn_gui_rpc_silent(rpc)),
		                                     QByteArray::fromHex(who.startsWith('@') ? who.mid(1) : who),
		                                     fzn_conversation_name(conversation)));
		return false;
	}
	if (!fzn_stage_out_done(where, staged)) {
		*said = QObject::tr("%1 could not be written.").arg(fzn_own_way(fzn_picked_shown(where)));
		return false;
	}
	*said = QObject::tr("Wrote %n line(s) with %1, %2, to %3.", nullptr, (int)lines)
	                .arg(fzn_conversation_name(conversation), fzn_size_words(bytes), fzn_own_way(fzn_picked_shown(where)));
	return true;
}

#endif /* FZN_GUI_CONVERSATION_EXPORT_H */
