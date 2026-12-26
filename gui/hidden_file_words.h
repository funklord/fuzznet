/*
 * A FILE NOT TO BE HAD, sec 2089: a line whose file reference is refused for
 * a name holding a sign that turns the writing or draws nothing (sec 2071).
 * It is never a file to open, and was shown as its raw `fzn:file/...` text
 * in the conversation and the chat list alike, with no way for a host to
 * say it otherwise (fuzzypickles, taking 4cd065f7). Now it is said in
 * words, which a host may replace with its own.
 *
 * AND ONE REFUSED FOR ANYTHING ELSE, sec 2094: a reference whose scheme and
 * two key fields are whole but whose size or name cannot be read -- "012
 * bill.pdf", "12 ../bill.pdf", "12" -- still showed as its raw text
 * (fuzzypickles, 2026-12-26). It is said too, and the host is told which of
 * the two it is. Anything less than the scheme and two whole fields is
 * shown as written: it may be somebody typing about a file.
 */
#ifndef FZN_GUI_HIDDEN_FILE_WORDS_H
#define FZN_GUI_HIDDEN_FILE_WORDS_H

extern "C" {
#include "../messages/attachment.h"
}

#include <QObject>
#include <QString>

#include <functional>

/* WHY THE FILE IS NOT TO BE HAD. */
typedef enum fzn_hidden_file_why {
	FZN_HIDDEN_FILE_NAME_HIDES = 0, /* sec 2089: its name holds signs that do not show */
	FZN_HIDDEN_FILE_UNREADABLE = 1  /* sec 2094: what it says of the file cannot be read */
} fzn_hidden_file_why_t;

/* A HOST'S WORDS for such a line, told why: for a name that hides, given
 * the name with each sign that hides written as `<U+XXXX>`, never the sign
 * itself, and the size the sender claims; for one that cannot be read, an
 * empty name and 0, there being none to trust. An empty answer keeps
 * fuzznet's words. */
typedef std::function<QString(fzn_hidden_file_why_t why, const QString &name_shown, quint64 size)>
        fzn_hidden_file_words_t;

/* Whether `text` is such a line, and its words into `*out`: the host's where
 * it gave any, else fuzznet's. */
static inline bool fzn_hidden_file_said(const char *text, size_t len, const fzn_hidden_file_words_t &host,
                                        QString *out)
{
	fzn_attachment_hidden_t h;
	fzn_hidden_file_why_t why = FZN_HIDDEN_FILE_NAME_HIDES;

	if (!fzn_attachment_hidden(text, len, &h)) {
		if (!fzn_attachment_unreadable(text, len))
			return false;
		why = FZN_HIDDEN_FILE_UNREADABLE;
		h.name_shown[0] = '\0';
		h.name_shown_len = 0;
		h.size = 0;
	}
	const QString host_words =
	        host ? host(why, QString::fromUtf8(h.name_shown, (int)h.name_shown_len), (quint64)h.size) : QString();
	*out = !host_words.isEmpty() ? host_words
	       : why == FZN_HIDDEN_FILE_UNREADABLE
	               ? QObject::tr("a file, not to be had: what it says of the file cannot be read")
	               : QObject::tr("a file, not to be had: its name holds signs that do not show");
	return true;
}

#endif
