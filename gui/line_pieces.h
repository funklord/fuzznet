/*
 * A LONG MESSAGE IN SEVERAL LINES, sec 1775. One holds FZN_MESSAGE_TEXT_MAX bytes,
 * which is five hundred letters of English and half that of Greek: words past it
 * go as more lines, one after another, cut where a person would pause -- between
 * two paragraphs, then two sentences, then two words -- and never inside a letter.
 */
#ifndef FZN_GUI_LINE_PIECES_H
#define FZN_GUI_LINE_PIECES_H

extern "C" {
#include "../messages/line.h"
}

#include <QByteArray>
#include <QList>

/* The most lines one is sent as: past it, it is a document. */
#define FZN_LINE_PIECES_MAX 40

/* The shortest a line is cut to for what goes with it, sec 2156. */
#define FZN_LINE_PIECE_LEAST 100

/* Where `text`, longer than `most`, is cut: how much the first piece takes. */
static inline int fzn_line_cut(const QByteArray &text, int most)
{
	for (const char *pause : { "\n\n", "\n", ". ", "? ", "! ", " " }) {
		const int keeps = pause[0] == ' ' || pause[0] == '\n' ? 0 : 1;
		const int at = (int)text.lastIndexOf(pause, most - keeps);

		/* NOT SO EARLY that most of the room is left empty. */
		if (at >= most / 2)
			return at + keeps;
	}
	int at = most;
	while (at > 1 && ((unsigned char)text.at(at) & 0xC0) == 0x80)
		at--;
	return at;
}

/* `text` as the lines it is sent in, the first at most `first` bytes, with what a
 * reply's reference leaves it, and each after at most `rest`. Empty for nothing
 * but spaces. */
static inline QList<QByteArray> fzn_line_pieces(QByteArray text, int first = (int)FZN_MESSAGE_TEXT_MAX,
                                                int rest = (int)FZN_MESSAGE_TEXT_MAX)
{
	QList<QByteArray> out;
	int most = first;

	for (text = text.trimmed(); !text.isEmpty(); text = text.trimmed(), most = rest) {
		const int n = text.size() <= most ? (int)text.size() : fzn_line_cut(text, most);
		out << text.left(n).trimmed();
		text.remove(0, n);
	}
	return out;
}

#endif
