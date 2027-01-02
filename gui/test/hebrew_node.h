/*
 * A NODE WHOSE PEOPLE WRITE HEBREW AND ARABIC, sec 2370, for the views' tests: who they are, what they
 * are called, and what they wrote, answered as the scripted nodes here answer. Lines of Hebrew that end
 * in a mark, that hold a time, a number, an address and an English name, and English ones among them.
 */
#ifndef FZN_GUI_TEST_HEBREW_NODE_H
#define FZN_GUI_TEST_HEBREW_NODE_H

#include <QByteArray>
#include <QList>
#include <QString>

#include <string.h>

/* THE PEOPLE: a name of two words, one in Arabic, one that ends in a number. */
#define HEB_NOA "נועה לוי"
#define HEB_SAMIR "سمير"
#define HEB_URI "אורי 2"
#define HEB_GROUP "משפחה (חגים)"
#define HEB_KEY_NOA "a0a0000000000000000000000000000000000000000000000000000000000001"
#define HEB_KEY_SAMIR "a0a0000000000000000000000000000000000000000000000000000000000002"
#define HEB_KEY_URI "a0a0000000000000000000000000000000000000000000000000000000000003"
#define HEB_KEY_GROUP "a0a00000000000000000000000000000000000000000000000000000000000c1"
#define HEB_SELF "a0a000000000000000000000000000000000000000000000000000000000005e"
#define HEB_ID(n) "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" #n
#define HEB_ROOT "c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0"

struct heb_line {
	const char *id;
	bool in;
	int minute; /* after 23:00 */
	const char *text;
	const char *who; /* in the group */
};

static const QList<heb_line> HEB_LINES = {
	{ HEB_ID(1), true, 1, "שלום! מה שלומך?", HEB_NOA },
	{ HEB_ID(2), false, 2, "אני מגיע ב-18:30, אוטובוס 5 (Line 5).", "" },
	{ HEB_ID(3), true, 3, "Hello, see you at 5!", HEB_SAMIR },
	{ HEB_ID(4), true, 4, "תראי https://example.org/a?b=1 זה טוב!", HEB_URI },
	{ HEB_ID(5), false, 5, "fzn:reply/" HEB_ID(1) " הכול *בסדר*, תודה!", "" },
	{ HEB_ID(6), true, 6, "fzn:file/" HEB_ROOT "/" HEB_ROOT "/90000 דוח שנתי 2026.pdf", HEB_NOA },
	{ HEB_ID(7), true, 7, "רשימה:\n1. חלב\n2. Cornflakes!\nsecond line, in English.\nוזהו.", HEB_SAMIR },
	{ HEB_ID(8), false, 8, "fzn:poll/one מתי נפגשים?\n18:00, אצל אורי\nמחר (Sunday)", "" },
	{ HEB_ID(9), false, 9, "ok, תודה.", "" },
};

/* AS THE NODE WRITES A WORD: its letters as they are. */
static inline QByteArray heb_word(const char *text)
{
	return QByteArray(text).replace('%', "%25").replace(' ', "%20").replace(',', "%2c").replace('\n', "%0a");
}

static inline QByteArray heb_answer(const char *line)
{
	const QByteArray asked(line);
	const bool group = asked == "list message @" + heb_word(HEB_GROUP) + " 0" || asked == "list message @" HEB_KEY_GROUP " 0";

	if (asked == "list contact 0")
		return "ok 3 0 " + heb_word(HEB_NOA) + "," HEB_KEY_NOA " " + heb_word(HEB_SAMIR) + "," HEB_KEY_SAMIR " " + heb_word(HEB_URI)
		       + "," HEB_KEY_URI "\n";
	if (asked == "get identity")
		return "ok " HEB_SELF " " HEB_SELF "\n";
	if (asked == "list group 0")
		return "ok 1 0 " + heb_word(HEB_GROUP) + ",4," HEB_KEY_GROUP ",1\n";
	if (asked == "get group " + heb_word(HEB_GROUP) + " member 0" || asked == "get group " HEB_KEY_GROUP " member 0")
		return "ok 4 0 *" HEB_SELF " " + heb_word(HEB_NOA) + " " + heb_word(HEB_SAMIR) + " " + heb_word(HEB_URI) + "\n";
	if (asked == "list message newest")
		return "ok 4 0 4 " HEB_KEY_NOA ",1700005800000,in,-,text," + heb_word("שלום! מה שלומך?") + " " HEB_KEY_GROUP
		       ",1700005700000,in," + heb_word(HEB_URI) + ",file," + heb_word("דוח שנתי 2026.pdf") + " " HEB_KEY_SAMIR
		       ",1700005600000,out,-,text," + heb_word("ok, תודה.") + " " HEB_KEY_URI ",1700005500000,in,-,text,"
		       + heb_word("See you at 5!") + "\n";
	if (asked == "list message unread")
		return "ok 2 0 2 " HEB_KEY_NOA ",2,0 " HEB_KEY_GROUP ",3,0\n";
	if (group || asked == "list message " + heb_word(HEB_NOA) + " 0") {
		QByteArray out = "ok 0 " + QByteArray::number(HEB_LINES.size()) + " 0";

		for (int i = HEB_LINES.size() - 1; i >= 0; i--) {
			const heb_line &l = HEB_LINES[i];
			const QByteArray at = QByteArray::number(1700002800000ll + l.minute * 60000ll);

			out += " " HEB_KEY_NOA "," + (group ? "@" + heb_word(HEB_GROUP) + (l.in ? ":" + heb_word(l.who) : "") : heb_word(HEB_NOA))
			       + "," + l.id
			       + (l.in ? ",in,read," : ",out,delivered,") + at + "," + at + ",1," + heb_word(l.text);
		}
		return out + "\n";
	}
	return QByteArray();
}

static inline size_t hebrew_node(const char *line, char *reply, size_t cap)
{
	const QByteArray said = heb_answer(line);

	if (said.isEmpty() || (size_t)said.size() >= cap)
		return 0;
	memcpy(reply, said.constData(), (size_t)said.size() + 1u);
	return (size_t)said.size();
}

#endif /* FZN_GUI_TEST_HEBREW_NODE_H */
