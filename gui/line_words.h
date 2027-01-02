/*
 * gui/line_words.h -- what a line says, in a person's words, sec 1129: for every list
 * that shows lines and is not the conversation they were said in.
 *
 * Header-only, with no Q_OBJECT.
 */
#ifndef FZN_GUI_LINE_WORDS_H
#define FZN_GUI_LINE_WORDS_H

#include "hidden_file_words.h"
#include "meet_view.h"
#include "poll_words.h"
#include "size_words.h"
#include "span_words.h"
#include "voice_words.h"
#include "own_way.h"

extern "C" {
#include "../local/rpc.h"
#include "../local/rpc_encoding.h"
#include "../messages/attachment.h"
#include "../messages/reply.h"
#include "../sticker/pack.h"
}

#include <QObject>
#include <QString>

#include <string.h>

/* WORDS AS THEY WERE WRITTEN, sec 1775: their lines kept, each in caret form -- and all but the
 * first set in, so that none reads as a line of the conversation's own. */
inline QString fzn_said_lines(const char *text, size_t len)
{
	char shown[4u * FZN_RPC_PEER_TEXT_MAX + 1u];
	QString out;

	for (size_t at = 0; at <= len;) {
		const char *end = (const char *)memchr(text + at, '\n', len - at);
		const size_t n = end ? (size_t)(end - text) - at : len - at;

		fzn_rpc_tty_escape(text + at, n && text[at + n - 1u] == '\r' ? n - 1u : n, shown, sizeof shown);
		out += (at ? QStringLiteral("\n    ") : QString()) + QString::fromUtf8(shown);
		at += n + 1u;
	}
	return out;
}

/* WHAT A FILE IS, by its name alone, for where there is room for a word: a photo, a video, and
 * anything else by what it is called. */
inline QString fzn_file_kind_words(const char *name, size_t len)
{
	const char *kind = fzn_attachment_kind(name, len);
	const int voice = fzn_voice_named(QString::fromUtf8(name, (int)len));
	char shown[4u * FZN_ATTACHMENT_NAME_MAX + 1u];

	if (voice >= 0)
		return fzn_voice_words(voice);
	if (kind && !strncmp(kind, "image/", 6))
		return QObject::tr("a photo");
	if (kind && !strncmp(kind, "video/", 6))
		return QObject::tr("a video");
	fzn_rpc_tty_escape(name, len < FZN_ATTACHMENT_NAME_MAX ? len : FZN_ATTACHMENT_NAME_MAX, shown, sizeof shown);
	return QObject::tr("a file, %1").arg(fzn_own_way(QString::fromUtf8(shown)));
}

/* THE FILE A LINE SENT, without the words it came with (sec 2290), into `*out`: false for a
 * line that sent none. */
inline bool fzn_file_line_head(const char *text, size_t len, const fzn_hidden_file_words_t &hidden, QString *out)
{
	static fzn_attachment_t file;
	char shown[4u * FZN_ATTACHMENT_NAME_MAX + 1u];

	if (!fzn_attachment_parse(text, len, &file))
		return fzn_hidden_file_said(text, len, hidden, out);
	const int voice = fzn_voice_named(QString::fromUtf8(file.name, (int)file.name_len));
	if (voice >= 0) {
		*out = fzn_voice_words(voice);
		return true;
	}
	fzn_rpc_tty_escape(file.name, file.name_len, shown, sizeof shown);
	*out = QObject::tr("a file: %1, %2").arg(fzn_own_way(QString::fromUtf8(shown)), fzn_size_words(file.size));
	return true;
}

/* BETWEEN A FILE AND ITS WORDS, which stand under it. */
#define FZN_FILE_WORDS_UNDER "\n    "

/* THE WORDS A FILE'S LINE CAME WITH, as bytes: none for one sent with none, or for no file. */
inline QByteArray fzn_file_words(const QByteArray &own)
{
	const size_t at = fzn_message_caption_at(own.constData(), (size_t)own.size());

	return at ? own.mid((int)at) : QByteArray();
}

/* WHAT A LINE SAYS, sec 1129: a file or a sticker said as one, by the
 * library's own readers (`fzn_attachment_parse`, `fzn_sticker_ref_parse`),
 * rather than as the reference it rides in; anything else as its text. All
 * of it someone else's, so all of it in caret form. A file not to be had,
 * its name hiding (sec 2089), in `hidden`'s words: it was its raw reference.
 * THE WORDS A FILE CAME WITH under it, sec 2290, whether or not it is to be had. */
inline QString fzn_line_words(const char *text, size_t len, const fzn_hidden_file_words_t &hidden)
{
	static fzn_sticker_ref_t sticker;
	char shown[4u * FZN_RPC_PEER_TEXT_MAX + 1u];
	QString out;

	if (fzn_file_line_head(text, len, hidden, &out)) {
		const size_t at = fzn_message_caption_at(text, len);

		return at < len ? out + QStringLiteral(FZN_FILE_WORDS_UNDER) + fzn_said_lines(text + at, len - at) : out;
	}
	if (fzn_sticker_ref_parse(text, len, &sticker)) {
		const char *said = sticker.text_len ? sticker.text : sticker.description;
		size_t said_len = sticker.text_len ? sticker.text_len : sticker.description_len;
		fzn_rpc_tty_escape(said, said_len, shown, sizeof shown);
		return said_len ? QObject::tr("a sticker: %1").arg(fzn_own_way(QString::fromUtf8(shown)))
		                : QObject::tr("a sticker");
	}
	/* HOW LONG LINES STAY is said with it, and is no reference a person reads (sec 2160). */
	uint32_t stay = 0;
	if (fzn_message_fade_parse(text, len, &stay))
		return stay ? QObject::tr("how long lines stay: %1").arg(fzn_span_words(stay)) : QObject::tr("how long lines stay: for good");
	/* A LINE PINNED, sec 2277, where the line that says so is quoted or kept. */
	uint8_t pin[FZN_MESSAGE_ID_LEN];
	if (const int pins = fzn_message_pin_parse(text, len, pin))
		return pins == 1 ? QObject::tr("a line pinned") : QObject::tr("a line unpinned");
	/* SOMEBODY INTRODUCED, sec 2284. */
	if (fzn_person_done(text, len, &out))
		return out;
	/* A POLL BY ITS QUESTION, where a line is quoted, kept or waits. */
	if (fzn_poll_said(text, len, &out))
		return out;
	return fzn_said_lines(text, len);
}

/* THE SAME WHERE THERE IS ROOM FOR THE START OF IT ALONE -- a quote, a bar, a list: a file sent
 * with words by what it is and them, "a photo: us at the lake", since its name and size
 * would take the room from what was said. */
inline QString fzn_line_brief(const char *text, size_t len, const fzn_hidden_file_words_t &hidden)
{
	static fzn_attachment_t file;
	const size_t at = fzn_message_caption_at(text, len);
	QString what;

	if (!at || at == len)
		return fzn_line_words(text, len, hidden);
	if (fzn_attachment_parse(text, len, &file))
		what = fzn_file_kind_words(file.name, file.name_len);
	else if (!fzn_hidden_file_said(text, len, hidden, &what))
		return fzn_line_words(text, len, hidden);
	return QObject::tr("%1: %2", "a file, and the words it came with").arg(what, fzn_said_lines(text + at, len - at));
}

#endif /* FZN_GUI_LINE_WORDS_H */
