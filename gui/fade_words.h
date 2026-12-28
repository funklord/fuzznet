#ifndef FZN_GUI_FADE_WORDS_H
#define FZN_GUI_FADE_WORDS_H

/*
 * HOW LONG A CONVERSATION'S LINES STAY, in a person's words, sec 2160: what the
 * conversation says of a line `fzn:fade/`, what its row in a list says, and the times
 * a row's menu offers.
 */

#include <QObject>
#include <QString>

#include "../messages/reply.h"
#include "span_words.h"

static const uint32_t FZN_FADE_OFFERED[] = { 3600u, 86400u, 604800u, 2592000u };

/* 1 where `text` says how long lines stay, `*out` then in words. A SENDER'S WORD OF
 * THEIR OWN DEVICES AND NO OTHERS: never that the line is gone everywhere. */
static inline bool fzn_fade_said(const char *text, size_t len, bool own, QString *out)
{
	uint32_t seconds = 0;

	if (!fzn_message_fade_parse(text, len, &seconds))
		return false;
	if (own)
		*out = seconds ? QObject::tr("From here on, lines go from your devices after %1.").arg(fzn_span_words(seconds))
		               : QObject::tr("From here on, lines stay on your devices.");
	else
		*out = seconds ? QObject::tr("From here on, lines go from the sender's devices after %1.")
		                         .arg(fzn_span_words(seconds))
		               : QObject::tr("From here on, lines stay on the sender's devices.");
	return true;
}

#endif
