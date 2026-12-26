/*
 * A FILE NOT TO BE HAD, sec 2089: a line whose file reference is refused for
 * a name holding a sign that turns the writing or draws nothing (sec 2071).
 * It is never a file to open, and was shown as its raw `fzn:file/...` text
 * in the conversation and the chat list alike, with no way for a host to
 * say it otherwise (fuzzypickles, taking 4cd065f7). Now it is said in
 * words, which a host may replace with its own.
 */
#ifndef FZN_GUI_HIDDEN_FILE_WORDS_H
#define FZN_GUI_HIDDEN_FILE_WORDS_H

extern "C" {
#include "../messages/attachment.h"
}

#include <QObject>
#include <QString>

#include <functional>

/* A HOST'S WORDS for such a line: given the name with each sign that hides
 * written as `<U+XXXX>`, never the sign itself, and the size the sender
 * claims. An empty answer keeps fuzznet's words. */
typedef std::function<QString(const QString &name_shown, quint64 size)> fzn_hidden_file_words_t;

/* Whether `text` is such a line, and its words into `*out`: the host's where
 * it gave any, else fuzznet's. */
static inline bool fzn_hidden_file_said(const char *text, size_t len, const fzn_hidden_file_words_t &host,
                                        QString *out)
{
	fzn_attachment_hidden_t h;

	if (!fzn_attachment_hidden(text, len, &h))
		return false;
	const QString host_words =
	        host ? host(QString::fromUtf8(h.name_shown, (int)h.name_shown_len), (quint64)h.size) : QString();
	*out = !host_words.isEmpty() ? host_words
	                             : QObject::tr("a file, not to be had: its name holds signs that do not show");
	return true;
}

#endif
