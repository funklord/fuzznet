/*
 * gui/poll_words.h -- a poll, a vote and a poll's end in a person's words, sec 2272, for a
 * list that shows a line and is not where the poll is answered (poll_view.h).
 *
 * Header-only, with no Q_OBJECT.
 */
#ifndef FZN_GUI_POLL_WORDS_H
#define FZN_GUI_POLL_WORDS_H

extern "C" {
#include "own_way.h"
#include "../local/rpc_encoding.h"
#include "../messages/reply.h"
}

#include <QObject>
#include <QString>

/* ANOTHER'S WORDS, none of their control bytes drawn. */
inline QString fzn_poll_words(const char *text, size_t len)
{
	char out[4u * FZN_MESSAGE_TEXT_MAX + 1u];

	fzn_rpc_tty_escape(text, len, out, sizeof out);
	return QString::fromUtf8(out);
}

/* WHAT A LIST SAYS of a poll's line, of a vote and of an end: false for any other line. */
inline bool fzn_poll_said(const char *text, size_t len, QString *out)
{
	uint8_t id[FZN_MESSAGE_ID_LEN];
	uint32_t choices = 0;
	fzn_message_poll_t p;

	if (fzn_message_poll_parse(text, len, &p))
		*out = QObject::tr("a poll: %1").arg(fzn_own_way(fzn_poll_words(p.question, p.question_len)));
	else if (fzn_message_vote_parse(text, len, id, &choices))
		*out = choices ? QObject::tr("voted in a poll") : QObject::tr("took back a vote");
	else if (fzn_message_poll_end_parse(text, len, id))
		*out = QObject::tr("ended a poll");
	else
		return false;
	return true;
}

#endif /* FZN_GUI_POLL_WORDS_H */
