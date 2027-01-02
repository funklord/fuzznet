/* A SCRIPTED NODE'S DRAFTS, sec 1760: `set draft` and its kin kept in memory,
 * for the tests of the views that keep what is typed. 0 for any other line. */
#ifndef FZN_GUI_TEST_DRAFT_NODE_H
#define FZN_GUI_TEST_DRAFT_NODE_H

#include <QByteArray>
#include <QList>
#include <QMap>

#include <stdio.h>
#include <string.h>

extern "C" {
#include "../../local/escape.h"
}

static QMap<QByteArray, QByteArray> draft_rows;
static int draft_refused, draft_sets;
static int draft_damaged; /* each text it keeps given but for its last byte */
/* A NODE THAT DOES NOT ANSWER, for a while: the next `draft_silent_gets`
 * reads, or every draft line while `draft_silent` stands, or all but the reads
 * while `draft_silent_sets` does. */
static int draft_silent_gets, draft_silent, draft_silent_sets;
static int draft_unheard; /* what is written is taken, and its answer lost */
static size_t draft_answer(const char *line, char *reply, size_t cap);

/* Whether `line` goes unanswered: a host's node answers it with nothing. */
static inline bool draft_unanswered(const char *line)
{
	const QList<QByteArray> w = QByteArray(line).split(' ');

	if (w.size() < 3 || w[1] != "draft")
		return false;
	if (draft_silent || (draft_silent_sets && w[0] != "get"))
		return true;
	if (draft_unheard && w[0] != "get") {
		char said[64];

		(void)draft_answer(line, said, sizeof said);
		return true;
	}
	if (w[0] == "get" && draft_silent_gets > 0) {
		draft_silent_gets--;
		return true;
	}
	return false;
}

static size_t draft_answer(const char *line, char *reply, size_t cap)
{
	const QList<QByteArray> w = QByteArray(line).split(' ');

	if (w.size() < 3 || w[1] != "draft")
		return 0;
	if (draft_refused)
		return (size_t)snprintf(reply, cap, "error this node keeps no drafts\n");
	if (w[0] == "get") {
		const QByteArray kept = draft_rows.value(w[2]), text = draft_damaged ? kept.chopped(qMin<qsizetype>(kept.size(), 1)) : kept;
		const size_t from = w.size() > 3 ? (size_t)w[3].toUInt() : 0u;
		size_t n, wrote = 0;

		if (text.isEmpty())
			return (size_t)snprintf(reply, cap, "ok none\n");
		n = (size_t)snprintf(reply, cap, "ok 5 %d %zu ", (int)text.size(), from);
		(void)fzn_escape((const uint8_t *)text.constData() + from, (size_t)text.size() - from, reply + n,
		                 (cap < 1000u ? cap : 1000u) - n - 2u, &wrote);
		return n + wrote + (size_t)snprintf(reply + n + wrote, cap - n - wrote, "\n");
	}
	if (w[0] == "remove") {
		draft_rows.remove(w[2]);
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	if (w[0] == "set" || w[0] == "add") {
		QByteArray text(512, '\0');
		size_t n = 0;

		draft_sets++;
		if (!fzn_unescape((const uint8_t *)w.last().constData(), (size_t)w.last().size(), (uint8_t *)text.data(),
		                  512u, &n))
			return (size_t)snprintf(reply, cap, "malformed\n");
		text.truncate((int)n);
		if (w[0] == "set")
			draft_rows[w[2]] = text;
		else
			draft_rows[w[2]] += text;
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	return 0;
}

#endif /* FZN_GUI_TEST_DRAFT_NODE_H */
