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

/* WHAT A LINE SAYS, sec 1129: a file or a sticker said as one, by the
 * library's own readers (`fzn_attachment_parse`, `fzn_sticker_ref_parse`),
 * rather than as the reference it rides in; anything else as its text. All
 * of it someone else's, so all of it in caret form. A file not to be had,
 * its name hiding (sec 2089), in `hidden`'s words: it was its raw reference. */
inline QString fzn_line_words(const char *text, size_t len, const fzn_hidden_file_words_t &hidden)
{
	static fzn_attachment_t file;
	static fzn_sticker_ref_t sticker;
	char shown[4u * FZN_RPC_PEER_TEXT_MAX + 1u];
	QString out;

	if (fzn_attachment_parse(text, len, &file)) {
		const int voice = fzn_voice_named(QString::fromUtf8(file.name, (int)file.name_len));
		if (voice >= 0)
			return fzn_voice_words(voice);
		fzn_rpc_tty_escape(file.name, file.name_len, shown, sizeof shown);
		return QObject::tr("a file: %1, %2").arg(QString::fromUtf8(shown), fzn_size_words(file.size));
	}
	if (fzn_hidden_file_said(text, len, hidden, &out))
		return out;
	if (fzn_sticker_ref_parse(text, len, &sticker)) {
		const char *said = sticker.text_len ? sticker.text : sticker.description;
		size_t said_len = sticker.text_len ? sticker.text_len : sticker.description_len;
		fzn_rpc_tty_escape(said, said_len, shown, sizeof shown);
		return said_len ? QObject::tr("a sticker: %1").arg(QString::fromUtf8(shown))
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
	/* ITS LINES KEPT, sec 1775, each in caret form -- and all but the first set
	 * in, so that none reads as a line of the conversation's own. */
	for (size_t at = 0; at <= len;) {
		const char *end = (const char *)memchr(text + at, '\n', len - at);
		const size_t n = end ? (size_t)(end - text) - at : len - at;

		fzn_rpc_tty_escape(text + at, n && text[at + n - 1u] == '\r' ? n - 1u : n, shown, sizeof shown);
		out += (at ? QStringLiteral("\n    ") : QString()) + QString::fromUtf8(shown);
		at += n + 1u;
	}
	return out;
}

#endif /* FZN_GUI_LINE_WORDS_H */
