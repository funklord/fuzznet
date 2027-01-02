/* See notebook_view.h. */

#include "notebook_view.h"
#include "tab_as_read.h"
#include "type_here.h"
#include <qtkit/qtkit_field.h>
#include <qtkit/qtkit_announce.h>
#include "compact.h"
#include "keep_place.h"
#include "count_words.h"
#include "file_steps.h"
#include "draft_keeper.h"
#include "long_work.h"
#include "picture_load.h"

#include <memory>
#include "staged_file.h"
#include "plain_label.h"
#include <qtkit/qtkit_sheet.h>
#include "combo.h"
#include "size_words.h"
#include "menu_exec.h"
/* A ROW THAT WRAPS, sec 989: qtkit's, the third copy gathered there (sec 1814). */
#include <qtkit/qtkit_flow_layout.h>
/* A FILE DIALOG'S FILTER, none on Android (sec 1975). */
#include <qtkit/qtkit_activity.h>
#include <qtkit/qtkit_wrapping_check.h>

#include "rpc_ask.h"
#include "host_names.h"
#include "own_way.h"

extern "C" {
#include "../local/client.h"
#include "../local/notes_out.h"
#include "../local/vocabulary.h"
#include "../node/notes.h"
#include "../notes/note.h"
#include "../pim/person.h"
#include "../pim/event.h"
#include "../pim/task.h"
#include "../pim/item_lines.h"
#include "../pim/mail.h"
}

#include <QThread>
#include <QApplication>
#include <QCheckBox>
#include <QComboBox>
#include <QDateEdit>
#include <QDateTime>
#include <QFile>
#include <QFileDialog>
#include <QFileInfo>
#include <QHBoxLayout>
#include <QImage>
#include <QLabel>
#include <QPixmap>
#include <QLayout>
#include <QLineEdit>
#include <QListWidget>
#include <QMouseEvent>
#include <QPlainTextEdit>
#include <QPointer>
#include <QPushButton>
#include <QScrollBar>
#include <QTemporaryFile>
#include <QTimeEdit>
#include <QTimeZone>
#include <QScrollArea>
#include <QVBoxLayout>
#include <QTextBlock>
#include <QTextCursor>

#include <stdlib.h>
#include <string.h>

/* A reply line, the grammar's bound and room for its newline. */
#define REPLY_CAP (FZN_REPLY_MAX + 2u)

static const int ROLE_ID = Qt::UserRole;
static const int ROLE_TYPE = Qt::UserRole + 1;
static const int ROLE_TITLE = Qt::UserRole + 2;
/* WHICH VERSION A ROW IS, sec 1987: its place among the note's rows, from 0,
 * where the note has more than one in the list; -1 otherwise. */
static const int ROLE_ROW = Qt::UserRole + 3;

size_t fzn_notebook_view_socket_ask(void *ctx, const char *line, char *reply, size_t reply_cap)
{
	const char *path = (const char *)ctx;
	const char *space;
	size_t verb_len, len = 0;
	int fd = -1;

	if (!path || !line || !reply || reply_cap < 2u)
		return 0;
	space = strchr(line, ' ');
	verb_len = space ? (size_t)(space - line) : strlen(line);
	if (fzn_client_connect(path, &fd) != FZN_CLIENT_OK)
		return 0;
	if (fzn_client_send(fd, (const uint8_t *)line, verb_len,
	                    space ? (const uint8_t *)space + 1 : nullptr,
	                    space ? strlen(space + 1) : 0u)
	            != FZN_CLIENT_OK
	    || fzn_client_recv(fd, (uint8_t *)reply, reply_cap - 1u, &len, 5000u) != FZN_CLIENT_OK)
		len = 0;
	fzn_client_close(fd);
	reply[len] = '\0';
	return len;
}

/* `%XX` back to the byte, as `node/notes.c` escapes a title. */
static QString unescape(const QString &text)
{
	QByteArray in = text.toUtf8(), out;
	int i;

	for (i = 0; i < in.size(); i++) {
		if (in[i] == '%' && i + 2 < in.size()) {
			bool ok = false;
			int v = in.mid(i + 1, 2).toInt(&ok, 16);

			if (ok) {
				out.append((char)v);
				i += 2;
				continue;
			}
		}
		out.append(in[i]);
	}
	return QString::fromUtf8(out);
}

/* TEXT AS A QPlainTextEdit GIVES IT BACK, so what was read compares with what
 * is shown (sec 1003): a line ended by CR LF or CR reads as LF, and a
 * no-break space as a space. */
static QString as_shown(QString text)
{
	text.replace(QStringLiteral("\r\n"), QStringLiteral("\n"));
	text.replace(QLatin1Char('\r'), QLatin1Char('\n'));
	text.replace(QChar(0x00a0), QLatin1Char(' '));
	return text;
}

/* AN ITEM AS LINES, secs 1624 and 1626 -- an address-book entry's or an
 * event's fields, one a line, `KIND (TYPE) *: VALUE` -- through
 * `pim/item_lines.h`, the one formatter and parser a terminal uses too.
 * The kinds' names are the note type's. */
static int item_names(int type, const char *const **names, size_t *n, int (**writes)(int))
{
	if (type == FZN_NOTE_TYPE_PERSON) {
		*names = fzn_person_kind_names;
		*n = FZN_PERSON_KIND_NAMES;
		*writes = fzn_person_kind_known;
		return 1;
	}
	if (type == FZN_NOTE_TYPE_TASK) {
		*names = fzn_task_kind_names;
		*n = FZN_TASK_KIND_NAMES;
		*writes = fzn_task_kind_known;
		return 1;
	}
	if (type == FZN_NOTE_TYPE_EVENT) {
		*names = fzn_event_kind_names;
		*n = FZN_EVENT_KIND_NAMES;
		*writes = fzn_event_kind_known;
		return 1;
	}
	return 0;
}

static QString item_shown(int type, const QByteArray &body)
{
	static char out[4 * 256 * 1024];
	const char *const *names;
	int (*writes)(int);
	size_t n, len = 0;

	if (!item_names(type, &names, &n, &writes)
	    || !fzn_item_lines_write(reinterpret_cast<const uint8_t *>(body.constData()), (size_t)body.size(), names, n,
	                             out, sizeof(out), &len))
		return QString();
	return QString::fromUtf8(out, (int)len);
}

/* A MAIL AS A PERSON READS IT, sec 1636: who, to whom and when, then its
 * text -- the message itself is MIME, base64 as often as not, and is kept
 * as it came, never edited here. */
static QString mail_shown(const QByteArray &message)
{
	static const char *const shown[] = { "From", "To", "Cc", "Date" };
	static char raw[4096], words[4096], text[256 * 1024];
	const uint8_t *m = reinterpret_cast<const uint8_t *>(message.constData());
	const size_t len = (size_t)message.size(), head = fzn_mail_body_at(m, len);
	size_t raw_n = 0, n = 0, h;
	QString out;

	for (h = 0; h < sizeof(shown) / sizeof(shown[0]); h++)
		if (fzn_mail_header(m, head, shown[h], 0, raw, sizeof(raw), &raw_n)
		    && fzn_mail_words(raw, raw_n, words, sizeof(words), &n))
			out += QStringLiteral("%1: %2\n").arg(QLatin1String(shown[h]), QString::fromUtf8(words, (int)n));
	out += QLatin1Char('\n');
	out += fzn_mail_text(m, len, text, sizeof(text), &n) ? QString::fromUtf8(text, (int)n)
	                                                     : QStringLiteral("(no plain text in this message)");
	return as_shown(out);
}

/* A NOTE's TEXT AS SHOWN: an item's fields as lines, a mail read, any
 * other text as it is. */
/* AN ENTRY's PHOTO, sec 1701, decoded from the PHOTO a vCard carried,
 * kept as it came (sec 1621): vCard 2.1 and 3.0's ENCODING=BASE64 or b,
 * and 4.0's `data:` URI. A photo by URL is not fetched. Empty for none. */
static QByteArray person_photo(const QByteArray &bytes)
{
	const uint8_t *body = reinterpret_cast<const uint8_t *>(bytes.constData());
	const size_t len = (size_t)bytes.size(), n = fzn_item_count(body, len);
	size_t i;

	for (i = 0; i < n; i++) {
		fzn_item_field_t f;

		if (!fzn_item_field(body, len, i, &f) || f.kind != FZN_PERSON_OTHER)
			continue;
		const QByteArray head = QByteArray(reinterpret_cast<const char *>(f.type), (int)f.type_len).toUpper();
		const QByteArray value = QByteArray(reinterpret_cast<const char *>(f.value), (int)f.value_len);
		QByteArray name = head.left(head.indexOf(';') < 0 ? head.size() : head.indexOf(';'));

		/* A GROUP before the name, `item1.PHOTO`. */
		if (name.contains('.'))
			name = name.mid(name.lastIndexOf('.') + 1);
		if (name != "PHOTO")
			continue;
		if (value.startsWith("data:")) {
			const int comma = value.indexOf(',');

			if (comma > 0 && value.left(comma).endsWith(";base64"))
				return QByteArray::fromBase64(value.mid(comma + 1));
			continue;
		}
		if (head.contains(";ENCODING=B") || head.contains(";BASE64"))
			return QByteArray::fromBase64(value);
	}
	return QByteArray();
}

static QString body_shown(int type, const QByteArray &bytes)
{
	if (type == FZN_NOTE_TYPE_PERSON || type == FZN_NOTE_TYPE_EVENT || type == FZN_NOTE_TYPE_TASK)
		return item_shown(type, bytes);
	if (type == FZN_NOTE_TYPE_MAIL)
		return mail_shown(bytes);
	return as_shown(QString::fromUtf8(bytes));
}

/* And back: 1 with the item in `*body`, or 0 with the line that does not
 * read named in `*why` -- nothing dropped without a word. */
static int item_parse(int type, const QString &text, QByteArray *body, QString *why)
{
	static uint8_t scratch[256 * 1024], out[256 * 1024 + 16];
	const QByteArray t = text.toUtf8();
	const char *const *names;
	int (*writes)(int);
	size_t n, len = 0, line = 0;
	fzn_item_lines_why_t w;

	if (!item_names(type, &names, &n, &writes))
		return 0;
	if (!fzn_item_lines_read(t.constData(), (size_t)t.size(), names, n, writes, scratch, sizeof(scratch), out,
	                         sizeof(out), &len, &line, &w)) {
		*why = w == FZN_ITEM_LINES_NO_COLON  ? QStringLiteral("line %1 has no \"kind: value\"").arg(line)
		       : w == FZN_ITEM_LINES_NO_KIND ? QStringLiteral("line %1 is not a kind of field").arg(line)
		       : w == FZN_ITEM_LINES_REFUSED ? QStringLiteral("line %1 names a kind this build does not write").arg(line)
		       : line                        ? QStringLiteral("line %1 is past what an item holds").arg(line)
		                                     : QStringLiteral("the fields do not fit");
		return 0;
	}
	*body = QByteArray(reinterpret_cast<const char *>(out), (int)len);
	return 1;
}

/* ---- an item's fields as rows, sec 1634 ----------------------------------- */

/* A KIND HOLDING ONE TIME, sec 1671: an event's start or end, a task's
 * due day, start or completion. An EXDATE or RDATE may be a list or a
 * PERIOD, and is left to its line. */
static bool time_kind(int type, int kind)
{
	if (type == FZN_NOTE_TYPE_EVENT)
		return kind == FZN_EVENT_START || kind == FZN_EVENT_END;
	if (type == FZN_NOTE_TYPE_TASK)
		return kind == FZN_TASK_DUE || kind == FZN_TASK_START || kind == FZN_TASK_COMPLETED;
	return false;
}

/* A KIND HOLDING A DAY, sec 1675: an address-book entry's birthday,
 * `YYYYMMDD` or `YYYY-MM-DD`; one with no year (`--0302`) stays typed. */
static bool day_kind(int type, int kind)
{
	return type == FZN_NOTE_TYPE_PERSON && kind == FZN_PERSON_BIRTHDAY;
}

static bool day_read(const QString &v, QDate *date)
{
	if (v.size() == 8 && !v.contains(QLatin1Char('-')))
		*date = QDate::fromString(v, QStringLiteral("yyyyMMdd"));
	else if (v.size() == 10)
		*date = QDate::fromString(v, QStringLiteral("yyyy-MM-dd"));
	else
		return false;
	return date->isValid();
}

/* A TASK's PRIORITY BY NAME, sec 1677: RFC 5545 sec 3.8.1.9's three
 * bands -- 1 to 4 high, 5 medium, 6 to 9 low -- as the chooser's index
 * (1 high, 2 medium, 3 low), 0 for none, or -1 for a value that is no
 * priority, which stays typed. */
static int priority_band(const QString &v)
{
	bool ok = false;
	const int p = v.toInt(&ok);

	if (v.isEmpty() || (ok && p == 0))
		return 0;
	if (!ok || p < 1 || p > 9)
		return -1;
	return p <= 4 ? 1 : p == 5 ? 2 : 3;
}

/* A KIND HOLDING PROSE, sec 1678: an event's or a task's description, an
 * entry's note -- paragraphs, which a one-line value cannot hold. */
static bool prose_kind(int type, int kind)
{
	return (type == FZN_NOTE_TYPE_EVENT && kind == FZN_EVENT_DESCRIPTION)
	       || (type == FZN_NOTE_TYPE_TASK && kind == FZN_TASK_DESCRIPTION)
	       || (type == FZN_NOTE_TYPE_PERSON && kind == FZN_PERSON_NOTE);
}

/* AN ADDRESS, sec 1679: vCard's ADR, seven parts split by `;` -- post
 * office box, extended, street, locality, region, postal code, country
 * (RFC 6350 sec 6.3.1) -- kept as written, `\;` `\,` `\\` `\n` escaped. */
static bool address_kind(int type, int kind)
{
	return type == FZN_NOTE_TYPE_PERSON && kind == FZN_PERSON_ADDRESS;
}

/* Its seven parts unescaped, or false for one that is no plain address --
 * more than seven, or a part that is a list (an unescaped `,`). */
static bool address_split(const QString &v, QStringList *parts)
{
	QString part;
	int i;

	parts->clear();
	for (i = 0; i < v.size(); i++) {
		const QChar c = v[i];

		if (c == QLatin1Char('\\') && i + 1 < v.size()) {
			const QChar e = v[++i];

			part += e == QLatin1Char('n') || e == QLatin1Char('N') ? QChar(QLatin1Char('\n')) : e;
		} else if (c == QLatin1Char(';')) {
			*parts << part;
			part.clear();
		} else if (c == QLatin1Char(',')) {
			return false;
		} else {
			part += c;
		}
	}
	*parts << part;
	if (parts->size() > 7)
		return false;
	while (parts->size() < 7)
		*parts << QString();
	return true;
}

static QString address_join(const QStringList &parts)
{
	QStringList out;

	for (QString p : parts) {
		p.replace(QLatin1Char('\\'), QStringLiteral("\\\\"));
		p.replace(QLatin1Char(';'), QStringLiteral("\\;"));
		p.replace(QLatin1Char(','), QStringLiteral("\\,"));
		p.replace(QLatin1Char('\n'), QStringLiteral("\\n"));
		out << p;
	}
	return out.join(QLatin1Char(';'));
}

/* THE PARTS A PERSON FILLS IN, by their place in ADR; the post office box
 * (0) is kept as it came. */
static const struct {
	int at;
	const char *name, *label;
} ADDRESS_PARTS[] = {
	{ 2, "street", "Street" },       { 1, "extended", "Flat, floor" }, { 3, "locality", "City" },
	{ 4, "region", "Region" },       { 5, "code", "Postal code" },     { 6, "country", "Country" },
};
#define ADDRESS_PARTS_N (int)(sizeof(ADDRESS_PARTS) / sizeof(ADDRESS_PARTS[0]))

/* A KIND HOLDING A RULE, sec 1672: an event's or a task's RRULE. */
static bool rule_kind(int type, int kind)
{
	return (type == FZN_NOTE_TYPE_EVENT && kind == FZN_EVENT_RULE)
	       || (type == FZN_NOTE_TYPE_TASK && kind == FZN_TASK_RULE);
}

/* THE RULES OFFERED BY NAME, sec 1672: the common ones, each repeating
 * from the item's own start -- its weekday, its day of the month. */
static const struct {
	const char *name, *rule;
} RULES[] = {
	{ "Every day", "FREQ=DAILY" },
	{ "Every weekday", "FREQ=WEEKLY;BYDAY=MO,TU,WE,TH,FR" },
	{ "Every week", "FREQ=WEEKLY" },
	{ "Every two weeks", "FREQ=WEEKLY;INTERVAL=2" },
	{ "Every month", "FREQ=MONTHLY" },
	{ "Every year", "FREQ=YEARLY" },
};
#define RULES_N (int)(sizeof(RULES) / sizeof(RULES[0]))

/* A KIND HOLDING AN ALARM, sec 1673: a VALARM's lines, BEGIN and END
 * left to the writer (sec 1630). */
static bool alarm_kind(int type, int kind)
{
	return (type == FZN_NOTE_TYPE_EVENT && kind == FZN_EVENT_ALARM)
	       || (type == FZN_NOTE_TYPE_TASK && kind == FZN_TASK_ALARM);
}

/* THE REMINDERS OFFERED BY NAME, sec 1673: a TRIGGER before the start. */
static const struct {
	const char *name, *trigger;
} REMINDERS[] = {
	{ "At the start", "PT0S" },           { "5 minutes before", "-PT5M" }, { "15 minutes before", "-PT15M" },
	{ "30 minutes before", "-PT30M" },    { "1 hour before", "-PT1H" },    { "1 day before", "-P1D" },
};
#define REMINDERS_N (int)(sizeof(REMINDERS) / sizeof(REMINDERS[0]))

/* An alarm's TRIGGER where it is a plain one -- `TRIGGER:VALUE`, no
 * parameter, so counted from the start -- else a null string. */
static QString alarm_trigger(const QString &alarm)
{
	for (const QString &l : alarm.split(QLatin1Char('\n')))
		if (l.startsWith(QLatin1String("TRIGGER:"), Qt::CaseInsensitive))
			return l.mid(8).toUpper();
	return QString();
}

/* The alarm with its TRIGGER `trigger`: a new one, shown, where it is
 * empty; else its TRIGGER line replaced, every other kept but an
 * ACKNOWLEDGED, since a reminder moved is a new one to ring (sec 1665). */
static QString alarm_with(const QString &alarm, const QString &trigger)
{
	QStringList out;
	bool put = false;

	if (alarm.isEmpty())
		return QStringLiteral("ACTION:DISPLAY\nDESCRIPTION:Reminder\nTRIGGER:%1").arg(trigger);
	for (const QString &l : alarm.split(QLatin1Char('\n'))) {
		if (l.startsWith(QLatin1String("ACKNOWLEDGED"), Qt::CaseInsensitive))
			continue;
		if (l.startsWith(QLatin1String("TRIGGER"), Qt::CaseInsensitive)
		    && (l.size() == 7 || l[7] == QLatin1Char(':') || l[7] == QLatin1Char(';'))) {
			if (!put)
				out << QStringLiteral("TRIGGER:%1").arg(trigger);
			put = true;
			continue;
		}
		out << l;
	}
	if (!put)
		out << QStringLiteral("TRIGGER:%1").arg(trigger);
	return out.join(QLatin1Char('\n'));
}

/* `YYYYMMDD`, or `YYYYMMDDTHHMMSS` with or without its `Z`, as a date, a
 * time and whether there is one, and the `Z`; false for anything else. */
static bool time_read(const QString &v, QDate *date, QTime *time, bool *has_time, bool *utc)
{
	const int n = (int)v.size();
	int i;

	if (n != 8 && n != 15 && n != 16)
		return false;
	for (i = 0; i < n; i++) {
		const QChar c = v[i];

		if (i == 8 ? c != QLatin1Char('T') : i == 15 ? c != QLatin1Char('Z') : !c.isDigit() || c.unicode() > '9')
			return false;
	}
	*date = QDate::fromString(v.left(8), QStringLiteral("yyyyMMdd"));
	*has_time = n > 8;
	*utc = n == 16;
	*time = *has_time ? QTime::fromString(v.mid(9, 6), QStringLiteral("HHmmss")) : QTime(0, 0);
	return date->isValid() && time->isValid();
}

/* A ROW: the kind chooser, the type, preferred, the value, and Remove. Its
 * widgets carry object names, so a test (and an accessibility tool) finds
 * each by what it is. */
void fzn_notebook_view::add_field_row(int kind, int preferred, const QString &type, const QString &value)
{
	const char *const *names;
	int (*writes)(int);
	size_t n, k;
	auto *row = new QWidget(m_fields);
	auto *line = new qtkit_flow_layout(nullptr, -1, -1, -1);
	auto *chooser = new fzn_combo_box(row);
	auto *type_edit = new QLineEdit(type, row);
	auto *pref = new qtkit_wrapping_check(QStringLiteral("Preferred"), row);
	auto *value_edit = new QLineEdit(value, row);
	auto *remove = new QPushButton(QStringLiteral("Remove"), row);
	auto *date_edit = new QDateEdit(row);
	auto *time_edit = new QTimeEdit(row);
	auto *all_day = new qtkit_wrapping_check(QStringLiteral("All day"), row);
	auto *repeat = new fzn_combo_box(row);
	auto *remind = new fzn_combo_box(row);
	auto *zone = new fzn_combo_box(row);
	auto *priority = new fzn_combo_box(row);
	auto *prose = new QPlainTextEdit(row);
	auto *address = new QWidget(row);
	QList<QLineEdit *> address_parts;
	const bool read_only = m_body->isReadOnly();
	int r;

	row->setObjectName(QStringLiteral("field_row"));
	chooser->setObjectName(QStringLiteral("field_kind"));
	chooser->setAccessibleName(QStringLiteral("Kind"));
	type_edit->setObjectName(QStringLiteral("field_type"));
	type_edit->setPlaceholderText(QStringLiteral("Type"));
	type_edit->setAccessibleName(QStringLiteral("Type"));
	pref->setObjectName(QStringLiteral("field_preferred"));
	value_edit->setObjectName(QStringLiteral("field_value"));
	value_edit->setPlaceholderText(QStringLiteral("Value"));
	value_edit->setAccessibleName(QStringLiteral("Value"));
	remove->setObjectName(QStringLiteral("field_remove"));
	date_edit->setObjectName(QStringLiteral("field_date"));
	date_edit->setAccessibleName(QStringLiteral("Date"));
	/* NO CALENDAR POPUP: it is a Qt::Popup, which aborts a Widgets app on
	 * Android under TalkBack (sec 1357); the date steps as a spin box. */
	date_edit->setDisplayFormat(QStringLiteral("yyyy-MM-dd"));
	time_edit->setObjectName(QStringLiteral("field_time"));
	time_edit->setAccessibleName(QStringLiteral("Time"));
	time_edit->setDisplayFormat(QStringLiteral("HH:mm"));
	all_day->setObjectName(QStringLiteral("field_all_day"));
	repeat->setObjectName(QStringLiteral("field_repeat"));
	repeat->setAccessibleName(QStringLiteral("Repeats"));
	repeat->addItem(QStringLiteral("How often?"), QString());
	for (r = 0; r < RULES_N; r++)
		repeat->addItem(QString::fromLatin1(RULES[r].name), QString::fromLatin1(RULES[r].rule));
	repeat->addItem(QStringLiteral("Other, typed"), QStringLiteral("typed"));
	remind->setObjectName(QStringLiteral("field_remind"));
	remind->setAccessibleName(QStringLiteral("Remind"));
	remind->addItem(QStringLiteral("When?"), QString());
	for (r = 0; r < REMINDERS_N; r++)
		remind->addItem(QString::fromLatin1(REMINDERS[r].name), QString::fromLatin1(REMINDERS[r].trigger));
	remind->addItem(QStringLiteral("Other, typed"), QStringLiteral("typed"));
	zone->setObjectName(QStringLiteral("field_zone"));
	zone->setAccessibleName(QStringLiteral("Time zone"));
	priority->setObjectName(QStringLiteral("field_priority"));
	priority->setAccessibleName(QStringLiteral("Priority"));
	priority->addItem(QStringLiteral("None"), QString());
	priority->addItem(QStringLiteral("High"), QStringLiteral("1"));
	priority->addItem(QStringLiteral("Medium"), QStringLiteral("5"));
	priority->addItem(QStringLiteral("Low"), QStringLiteral("9"));
	prose->setObjectName(QStringLiteral("field_prose"));
	prose->setAccessibleName(QStringLiteral("Value"));
	prose->setPlaceholderText(QStringLiteral("Value"));
	prose->setTabChangesFocus(true);
	address->setObjectName(QStringLiteral("field_address"));
	{
		auto *parts = new qtkit_flow_layout(nullptr, -1, -1, -1);

		for (r = 0; r < ADDRESS_PARTS_N; r++) {
			auto *part = new QLineEdit(address);

			part->setObjectName(QStringLiteral("field_address_%1").arg(QString::fromLatin1(ADDRESS_PARTS[r].name)));
			part->setPlaceholderText(QString::fromLatin1(ADDRESS_PARTS[r].label));
			part->setAccessibleName(QString::fromLatin1(ADDRESS_PARTS[r].label));
			part->setReadOnly(read_only);
			parts->addWidget(part);
			address_parts << part;
		}
		address->setLayout(parts);
	}
	/* THREE LINES TALL, and growing no further: a row among rows. Lines of
	 * the font, which a character cell honours as three rows. */
	{
		const int three = prose->fontMetrics().lineSpacing() * 3 + 2 * prose->frameWidth()
		                  + (int)prose->document()->documentMargin() * 2;

		prose->setFixedHeight(three); /* qtty-allow: three of the font's lines, not pixels chosen */
	}
	/* THE KINDS THIS TYPE WRITES, and the row's own where it is one this
	 * build does not -- kept, so an edit loses nothing. */
	if (item_names(m_item_type, &names, &n, &writes)) {
		for (k = 1; k < n; k++)
			if (names[k] && (!writes || writes((int)k) || (int)k == kind))
				chooser->addItem(QString::fromLatin1(names[k]), (int)k);
	}
	if (kind > 0 && chooser->findData(kind) < 0)
		chooser->addItem(QStringLiteral("#%1").arg(kind), kind);
	chooser->setCurrentIndex(kind > 0 ? chooser->findData(kind) : 0);
	pref->setChecked(preferred != 0);
	/* ITS RANK KEPT, sec 1691: vCard's PREF runs 1 to 100, and a box
	 * saved as 1 changed a 5 on any edit of the entry. */
	pref->setProperty("rank", preferred);
	value_edit->setText(value);
	type_edit->setReadOnly(read_only);
	value_edit->setReadOnly(read_only);
	chooser->setEnabled(!read_only);
	pref->setEnabled(!read_only);
	remove->setEnabled(!read_only);
	date_edit->setEnabled(!read_only);
	time_edit->setEnabled(!read_only);
	all_day->setEnabled(!read_only);
	repeat->setEnabled(!read_only);
	remind->setEnabled(!read_only);
	zone->setEnabled(!read_only);
	priority->setEnabled(!read_only);
	prose->setReadOnly(read_only);
	line->addWidget(chooser);
	line->addWidget(type_edit);
	line->addWidget(pref);
	line->addWidget(value_edit);
	line->addWidget(date_edit);
	line->addWidget(time_edit);
	line->addWidget(all_day);
	line->addWidget(repeat);
	line->addWidget(remind);
	line->addWidget(zone);
	line->addWidget(priority);
	line->addWidget(prose);
	line->addWidget(address);
	line->addWidget(remove);
	row->setLayout(line);
	static_cast<QVBoxLayout *>(m_fields->layout())->insertWidget(m_fields->layout()->count() - 1, row);
	/* A TIME CHOSEN, sec 1671: for a kind holding one time, a date and a
	 * time -- "All day" for a date alone -- in place of the value typed.
	 * The value stays what a save reads: the choosers write it as
	 * iCalendar does, a `Z` kept, the wall-clock time in the row's own
	 * zone with no zone of this host's applied. A value they cannot show
	 * (a list, a PERIOD, a typo) leaves them off and the value shown. */
	auto show_when = [this, chooser, type_edit, pref, value_edit, date_edit, time_edit, all_day, repeat, remind, zone, priority, prose, address,
	                  address_parts]() {
		QDate date;
		QTime time;
		bool has_time = true, utc = false;
		const QString v = value_edit->text();
		const bool is_day = day_kind(m_item_type, chooser->currentData().toInt());
		const bool shown = is_day ? v.isEmpty() || day_read(v, &date)
		                          : time_kind(m_item_type, chooser->currentData().toInt())
		                                    && (v.isEmpty() || time_read(v, &date, &time, &has_time, &utc));
		/* A RULE BY NAME, sec 1672: one of the common ones, or none yet;
		 * any other, or Other chosen, typed. */
		const bool is_rule = rule_kind(m_item_type, chooser->currentData().toInt());
		const int named = v.isEmpty() ? 0 : repeat->findData(v.toUpper());
		const bool typed = !is_rule || named < 0 || repeat->property("typed").toBool();

		repeat->blockSignals(true);
		if (is_rule)
			repeat->setCurrentIndex(named < 0 || typed ? repeat->count() - 1 : named);
		repeat->blockSignals(false);
		repeat->setVisible(is_rule);
		/* A REMINDER BY NAME, sec 1673: its plain TRIGGER one of the
		 * common ones, or none yet; any other alarm typed. */
		const bool is_alarm = alarm_kind(m_item_type, chooser->currentData().toInt());
		const QString trigger = alarm_trigger(v);
		const int reminder = v.isEmpty() ? 0 : trigger.isEmpty() ? -1 : remind->findData(trigger);
		const bool alarm_typed = reminder < 0 || remind->property("typed").toBool();

		remind->blockSignals(true);
		if (is_alarm)
			remind->setCurrentIndex(alarm_typed ? remind->count() - 1 : reminder);
		remind->blockSignals(false);
		remind->setVisible(is_alarm);

		date_edit->blockSignals(true);
		time_edit->blockSignals(true);
		all_day->blockSignals(true);
		if (is_day)
			has_time = false;
		if (shown && !v.isEmpty()) {
			date_edit->setDate(date);
			/* A DAY ALONE offers 09:00 when All day is unticked. */
			time_edit->setTime(has_time ? time : QTime(9, 0));
			all_day->setChecked(!has_time);
		} else if (shown) {
			date_edit->setDate(QDate::currentDate());
			time_edit->setTime(QTime(9, 0));
			all_day->setChecked(is_day);
		}
		date_edit->blockSignals(false);
		time_edit->blockSignals(false);
		all_day->blockSignals(false);
		date_edit->setVisible(shown);
		time_edit->setVisible(shown && !all_day->isChecked());
		/* A BIRTHDAY is a day: no time, and nothing to untick. */
		all_day->setVisible(shown && !is_day);
		/* ITS ZONE, sec 1676, for a time of day not in UTC: the TZID,
		 * the row's type word, chosen from the zones this host knows,
		 * or none for the device's own. The list is made the first time
		 * it is shown; a zone not in it -- a vendor's `/`-prefixed one --
		 * is added, so choosing nothing loses it. */
		const bool zoned = shown && !is_day && !all_day->isChecked() && !utc;

		if (zoned && !zone->count()) {
			zone->blockSignals(true);
			zone->addItem(QStringLiteral("This device's zone"), QString());
			for (const QByteArray &z : QTimeZone::availableTimeZoneIds())
				zone->addItem(QString::fromLatin1(z), QString::fromLatin1(z));
			zone->blockSignals(false);
		}
		if (zoned) {
			const QString tz = type_edit->text();
			int at = zone->findData(tz);

			zone->blockSignals(true);
			if (at < 0) {
				zone->addItem(tz, tz);
				at = zone->count() - 1;
			}
			zone->setCurrentIndex(at);
			zone->blockSignals(false);
		}
		zone->setVisible(zoned);
		/* WHAT ONLY AN ENTRY OF A PERSON HAS, sec 2195: which of their
		 * numbers it is, and the one to use first. Beside a start they
		 * are two questions with no answer, standing before the date;
		 * one that came in with an event is shown all the same. */
		const bool of_person = m_item_type == FZN_NOTE_TYPE_PERSON;

		type_edit->setVisible(!zoned && (of_person || !type_edit->text().isEmpty()));
		pref->setVisible(of_person || pref->isChecked());
		/* A PRIORITY BY ITS BAND, sec 1677; one that is no priority typed. */
		const bool is_priority = m_item_type == FZN_NOTE_TYPE_TASK
		                         && chooser->currentData().toInt() == FZN_TASK_PRIORITY;
		const int band = is_priority ? priority_band(v) : -1;

		priority->blockSignals(true);
		if (band >= 0)
			priority->setCurrentIndex(band);
		priority->blockSignals(false);
		priority->setVisible(band >= 0);
		/* PROSE IN A BOX OF LINES, sec 1678, filled from the value
		 * unless it is what the box already holds. */
		const bool is_prose = prose_kind(m_item_type, chooser->currentData().toInt());

		if (is_prose && prose->toPlainText() != v) {
			prose->blockSignals(true);
			prose->setPlainText(v);
			prose->blockSignals(false);
		}
		prose->setVisible(is_prose);
		/* AN ADDRESS IN ITS PARTS, sec 1679; one that is no plain
		 * address typed. */
		QStringList parts;
		const bool is_address = address_kind(m_item_type, chooser->currentData().toInt()) && address_split(v, &parts);

		if (is_address)
			for (int k = 0; k < ADDRESS_PARTS_N; k++)
				if (address_parts[k]->text() != parts[ADDRESS_PARTS[k].at])
					address_parts[k]->setText(parts[ADDRESS_PARTS[k].at]);
		address->setVisible(is_address);
		value_edit->setVisible(!shown && (!is_rule || typed) && (!is_alarm || alarm_typed) && band < 0
		                        && !is_prose && !is_address);
		return shown;
	};
	auto write_when = [this, chooser, value_edit, date_edit, time_edit, all_day, show_when]() {
		const bool utc = value_edit->text().endsWith(QLatin1Char('Z'));
		/* A BIRTHDAY kept in the form it came in, dashed or not. */
		const bool dashed = day_kind(m_item_type, chooser->currentData().toInt())
		                    && value_edit->text().contains(QLatin1Char('-'));
		QString v = date_edit->date().toString(dashed ? QStringLiteral("yyyy-MM-dd") : QStringLiteral("yyyyMMdd"));

		if (!all_day->isChecked())
			v += time_edit->time().toString(QStringLiteral("'T'HHmmss")) + (utc ? QStringLiteral("Z") : QString());
		value_edit->setText(v);
		/* WRITTEN BY A CHOOSER, not typed: a kind changed under it may
		 * leave it rather than carry it as typed. */
		value_edit->setProperty("chosen", true);
		show_when();
		lines_from_rows();
	};
	/* A DATE SHOWN IS A DATE HELD (fuzzypickles' walk): a row added, or
	 * one made a start, shows today, and the line says so -- as a new
	 * event's start is made -- rather than a day no save would keep. */
	if (show_when() && value_edit->text().isEmpty() && !read_only)
		write_when();
	/* A VALUE READ IN, a chooser showing it, is as good as chosen there:
	 * only one shown to type is the person's own words. */
	else if (!value_edit->text().isEmpty() && value_edit->isHidden())
		value_edit->setProperty("chosen", true);
	connect(chooser, QOverload<int>::of(&QComboBox::currentIndexChanged), this,
	        [this, chooser, value_edit, repeat, show_when, write_when]() {
		/* A VALUE A CHOOSER WROTE belongs to its kind: a day is no
		 * reminder, so a start made an alarm asks When? rather than
		 * showing "20261224" as Other, typed. One the new kind reads
		 * stays; one typed is the person's and always stays. */
		const int now = chooser->currentData().toInt();
		const QString v = value_edit->text();
		QDate date;
		QTime time;
		bool has_time = true, utc = false;
		const bool fits = day_kind(m_item_type, now) ? day_read(v, &date)
		                  : time_kind(m_item_type, now) ? time_read(v, &date, &time, &has_time, &utc)
		                  : rule_kind(m_item_type, now) ? repeat->findData(v.toUpper()) > 0
		                  : alarm_kind(m_item_type, now) ? !alarm_trigger(v).isEmpty()
		                  : m_item_type == FZN_NOTE_TYPE_TASK && now == FZN_TASK_PRIORITY ? priority_band(v) >= 0
		                                                                                    : false;

		if (value_edit->property("chosen").toBool() && !fits) {
			value_edit->clear();
			value_edit->setProperty("chosen", false);
		}
		if (show_when() && value_edit->text().isEmpty() && !value_edit->isReadOnly())
			write_when();
		else
			lines_from_rows();
	});
	connect(type_edit, &QLineEdit::textEdited, this, [this]() { lines_from_rows(); });
	connect(pref, &QCheckBox::toggled, this, [this]() { lines_from_rows(); });
	connect(value_edit, &QLineEdit::textEdited, this, [this, value_edit, show_when]() {
		value_edit->setProperty("chosen", false);
		show_when();
		lines_from_rows();
	});
	connect(date_edit, &QDateEdit::dateChanged, this, write_when);
	connect(time_edit, &QTimeEdit::timeChanged, this, write_when);
	connect(all_day, &QCheckBox::toggled, this, write_when);
	/* A PART OF AN ADDRESS typed, sec 1679: the ADR written again. */
	auto write_address = [this, value_edit, address_parts]() {
		QStringList parts;

		/* THE POST OFFICE BOX, and any part not shown, as it was. */
		if (!address_split(value_edit->text(), &parts))
			parts = QStringList({ QString(), QString(), QString(), QString(), QString(), QString(), QString() });
		for (int k = 0; k < ADDRESS_PARTS_N; k++)
			parts[ADDRESS_PARTS[k].at] = address_parts[k]->text();
		value_edit->setText(address_join(parts));
		lines_from_rows();
	};
	for (QLineEdit *part : address_parts)
		connect(part, &QLineEdit::textEdited, this, write_address);
	connect(prose, &QPlainTextEdit::textChanged, this, [this, prose, value_edit]() {
		value_edit->setText(prose->toPlainText());
		lines_from_rows();
	});
	/* A BAND CHOSEN writes 1, 5 or 9, or none; a value held -- a 2, say
	 * -- is left as it is until a band is chosen. */
	connect(priority, QOverload<int>::of(&QComboBox::currentIndexChanged), this, [this, priority, value_edit]() {
		value_edit->setText(priority->currentData().toString());
		value_edit->setProperty("chosen", true);
		lines_from_rows();
	});
	connect(zone, QOverload<int>::of(&QComboBox::currentIndexChanged), this, [this, zone, type_edit]() {
		type_edit->setText(zone->currentData().toString());
		lines_from_rows();
	});
	connect(remind, QOverload<int>::of(&QComboBox::currentIndexChanged), this, [this, remind, value_edit]() {
		const QString trigger = remind->currentData().toString();

		remind->setProperty("typed", trigger == QLatin1String("typed"));
		if (trigger == QLatin1String("typed")) {
			value_edit->setVisible(true);
			return;
		}
		value_edit->setText(trigger.isEmpty() ? QString() : alarm_with(value_edit->text(), trigger));
		value_edit->setProperty("chosen", true);
		value_edit->setVisible(false);
		lines_from_rows();
	});
	connect(repeat, QOverload<int>::of(&QComboBox::currentIndexChanged), this, [this, repeat, value_edit]() {
		const QString rule = repeat->currentData().toString();

		/* OTHER, TYPED: the value kept and shown to type, and kept typed
		 * while it is edited, though it come to read as a named one. */
		repeat->setProperty("typed", rule == QLatin1String("typed"));
		if (rule == QLatin1String("typed")) {
			value_edit->setVisible(true);
			return;
		}
		value_edit->setText(rule);
		value_edit->setProperty("chosen", true);
		value_edit->setVisible(false);
		lines_from_rows();
	});
	connect(remove, &QPushButton::clicked, this, [this, row]() {
		row->hide();
		row->deleteLater();
		row->setObjectName(QStringLiteral("field_removed"));
		lines_from_rows();
	});
}

/* THE ROWS FROM THE LINES: every field of the item they read as. Lines
 * that do not read are left as lines, shown, the reason said. */
void fzn_notebook_view::rows_from_lines()
{
	QByteArray body;
	QString why;
	fzn_item_field_t f;
	size_t i;

	if (!m_item_type || m_syncing)
		return;
	if (item_parse(m_item_type, m_body->toPlainText(), &body, &why) != 1) {
		m_lines_shown = true;
		set_status(QStringLiteral("The fields are shown as lines: %1").arg(why));
		show_item_form();
		return;
	}
	/* A ROW ADDED AND NOT YET GIVEN A VALUE is no field, so no line holds
	 * it: kept across a rebuild of the same note -- a host's poll sets the
	 * lines again -- as the person is filling it in (fuzzypickles' walk:
	 * gone within 2.5 s). Its kind and type go with it. */
	QList<QPair<int, QString>> empty;

	if (m_rows_note == m_open && !m_body->isReadOnly())
		for (QWidget *row : m_fields->findChildren<QWidget *>(QStringLiteral("field_row"), Qt::FindDirectChildrenOnly))
			if (row->findChild<QLineEdit *>(QStringLiteral("field_value"))->text().isEmpty())
				empty << qMakePair(row->findChild<QComboBox *>(QStringLiteral("field_kind"))->currentData().toInt(),
				                   row->findChild<QLineEdit *>(QStringLiteral("field_type"))->text());
	m_rows_text = m_body->toPlainText();
	m_rows_note = m_open;
	m_rows_read_only = m_body->isReadOnly();
	m_syncing = true;
	for (QWidget *row : m_fields->findChildren<QWidget *>(QStringLiteral("field_row"), Qt::FindDirectChildrenOnly)) {
		row->setObjectName(QStringLiteral("field_removed"));
		row->hide();
		row->deleteLater();
	}
	for (i = 0; fzn_item_field(reinterpret_cast<const uint8_t *>(body.constData()), (size_t)body.size(), i, &f); i++)
		add_field_row(f.kind, f.pref, QString::fromUtf8(reinterpret_cast<const char *>(f.type), (int)f.type_len),
		              QString::fromUtf8(reinterpret_cast<const char *>(f.value), (int)f.value_len));
	for (const auto &row : empty)
		add_field_row(row.first, 0, row.second, QString());
	m_syncing = false;
}

/* THE LINES FROM THE ROWS, so a save -- which reads the lines -- saves
 * what the rows say. A row with no value is not yet a field. */
void fzn_notebook_view::lines_from_rows()
{
	static uint8_t scratch[256 * 1024], out[256 * 1024 + 16];
	fzn_item_builder_t b;
	size_t len = 0;
	QByteArray body;

	if (!m_item_type || m_syncing)
		return;
	fzn_item_begin(&b, scratch, sizeof(scratch));
	for (QWidget *row : m_fields->findChildren<QWidget *>(QStringLiteral("field_row"), Qt::FindDirectChildrenOnly)) {
		const auto *chooser = row->findChild<QComboBox *>(QStringLiteral("field_kind"));
		const QByteArray type = row->findChild<QLineEdit *>(QStringLiteral("field_type"))->text().toUtf8();
		const QByteArray value = row->findChild<QLineEdit *>(QStringLiteral("field_value"))->text().toUtf8();
		const QCheckBox *box = row->findChild<QCheckBox *>(QStringLiteral("field_preferred"));
		const int rank = box->property("rank").toInt();
		const unsigned pref = box->isChecked() ? (rank > 0 ? (unsigned)rank : 1u) : 0u;

		if (value.isEmpty() || chooser->currentIndex() < 0)
			continue;
		fzn_item_add(&b, chooser->currentData().toInt(), (uint8_t)pref,
		             reinterpret_cast<const uint8_t *>(type.constData()), (size_t)type.size(),
		             reinterpret_cast<const uint8_t *>(value.constData()), (size_t)value.size());
	}
	if (!fzn_item_finish(&b, out, sizeof(out), &len)) {
		set_status(QStringLiteral("The fields are past what an item holds."));
		return;
	}
	body = QByteArray(reinterpret_cast<const char *>(out), (int)len);
	m_syncing = true;
	m_body->setPlainText(item_shown(m_item_type, body));
	m_syncing = false;
	m_rows_text = m_body->toPlainText();
}

bool fzn_notebook_view::rows_stale() const
{
	return m_body->toPlainText() != m_rows_text || m_open != m_rows_note || m_body->isReadOnly() != m_rows_read_only;
}

/* ROWS OR LINES, for an item; neither bar for any other note. */
void fzn_notebook_view::show_item_form()
{
	const bool item = m_item_type != 0;
	const bool rows = item && !m_lines_shown;

	m_fields_area->setVisible(rows);
	m_fields_bar->setVisible(item);
	m_body->setVisible(!rows);
	m_add_field->setEnabled(rows && !m_body->isReadOnly());
	/* DONE OR NOT, by the task's own STATUS as its lines now read. */
	{
		QByteArray body;
		QString why;
		const bool task = m_item_type == FZN_NOTE_TYPE_TASK;
		const bool done = task && item_parse(m_item_type, m_body->toPlainText(), &body, &why) == 1
		                  && fzn_task_done(reinterpret_cast<const uint8_t *>(body.constData()), (size_t)body.size());

		m_task_done->setVisible(task);
		m_task_done->setEnabled(task && !m_body->isReadOnly());
		m_task_done->setText(done ? QStringLiteral("Mark not done") : QStringLiteral("Mark done"));
	}
	m_as_lines->setText(m_lines_shown ? QStringLiteral("Edit as fields") : QStringLiteral("Edit as lines"));
}

static QDateTime version_when(const QString &item)
{
	return QDateTime::fromMSecsSinceEpoch(
	        (qint64)item.section(QLatin1Char(','), 0, 0).toULongLong());
}

/* The day a version was written, local time, as the day chooser names it. */
static QString version_day(const QString &item)
{
	return version_when(item).toString(QStringLiteral("yyyy-MM-dd"));
}

/* With `day`, the date leads -- the whole label, as `history()` gives it;
 * without, the time alone, as the chooser of one day's versions shows it
 * (sec 605). */
static QString version_label(const QString &item, bool day, const QHash<QString, QString> &names)
{
	QString when = version_when(item).toString(day ? QStringLiteral("yyyy-MM-dd HH:mm")
	                                               : QStringLiteral("HH:mm:ss"));
	const QString key = item.section(QLatin1Char(','), 1, 1);
	const QString writer = names.value(key.toLower(), key);

	if (item.section(QLatin1Char(','), 2, 2) != QStringLiteral("here"))
		return QStringLiteral("%1, by %2 -- not here yet").arg(when, writer);
	return QStringLiteral("%1, by %2 -- %3")
	        .arg(when, writer, unescape(item.section(QLatin1Char(','), 3)));
}

/* A NOTE's LABELS IN ONE FIELD, sec 1692: comma-separated, a comma inside
 * a label written `\,` and a backslash `\\` -- an imported label such as
 * CATEGORIES `Team\,s` was split in two by any edit of the field. */
static QString labels_shown(const QString &held)
{
	QStringList out;

	if (held.isEmpty())
		return QString();
	for (QString one : held.split(QLatin1Char('\0'))) {
		one.replace(QLatin1Char('\\'), QStringLiteral("\\\\"));
		one.replace(QLatin1Char(','), QStringLiteral("\\,"));
		out << one;
	}
	return out.join(QStringLiteral(", "));
}

/* The labels as typed, split at each comma not escaped. */
static QStringList labels_typed(const QString &text)
{
	QStringList out;
	QString one;
	int i;

	for (i = 0; i < text.size(); i++) {
		if (text[i] == QLatin1Char('\\') && i + 1 < text.size()) {
			one += text[++i];
		} else if (text[i] == QLatin1Char(',')) {
			out << one;
			one.clear();
		} else {
			one += text[i];
		}
	}
	out << one;
	return out;
}

fzn_notebook_view::fzn_notebook_view(fzn_notebook_view_ask_t ask, void *ask_ctx, QWidget *parent)
        : QWidget(parent), m_ask(ask), m_ask_ctx(ask_ctx), m_rpc(new fzn_gui_rpc)
{
	fzn_gui_rpc_init(m_rpc, ask, ask_ctx);
	auto *outer = new QVBoxLayout(this);
	auto *top = new QHBoxLayout();
	auto *edit_row = new qtkit_flow_layout(nullptr, -1, -1, -1);
	auto *trash_row = new qtkit_flow_layout(nullptr, -1, -1, -1);
	auto *share_row = new qtkit_flow_layout(nullptr, -1, -1, -1);

	m_trees = new fzn_combo_box(this);
	/* NOT AS WIDE AS ITS LONGEST CHOICE, sec 2121: "My notes (and 1 shared
	 * with you)" made the page 332 px, past a 320 px cover screen, and a
	 * long sharer's name would make it wider; the choice shown is cut, and
	 * the list opened shows each whole. */
	m_trees->setSizeAdjustPolicy(QComboBox::AdjustToMinimumContentsLengthWithIcon);
	m_trees->setMinimumContentsLength(12);
	m_up =new QPushButton(QStringLiteral("Up"), this);
	m_location = fzn_plain_label(this);
	m_status = fzn_plain_label(this);
	qtkit_announce_changes(m_status);
	m_status->setWordWrap(true);
	m_list = new QListWidget(this);
	/* A LONG TITLE WRAPS, sec 1650: at a phone's width it ran past the
	 * edge and the list scrolled sideways (fuzzypickles, 2026-12-03). */
	m_list->setWordWrap(true);
	m_show_trash = new qtkit_wrapping_check(QStringLiteral("Show trash"), this);
	m_show_archived = new qtkit_wrapping_check(QStringLiteral("Show archived"), this);
	m_pin = new QPushButton(QStringLiteral("Pin"), this);
	m_archive = new QPushButton(QStringLiteral("Archive"), this);
	m_photo = fzn_plain_label(this);
	m_photo->setObjectName(QStringLiteral("person_photo"));
	m_photo->hide();
	m_title = new QLineEdit(this);
	m_title->setObjectName(QStringLiteral("note_title"));
	/* TWO EMPTY FIELDS OTHERWISE, and nothing says which is which, sec 2195. */
	m_title->setPlaceholderText(tr("Title"));
	m_labels = new QLineEdit(this);
	m_labels->setPlaceholderText(QStringLiteral("Labels, separated by commas"));
	m_labels->setAccessibleName(QStringLiteral("Labels"));
	/* PLAIN TEXT BY CONSTRUCTION: a note's own text never renders as rich
	 * text (fuzzypickles' sec 28). */
	m_body = new QPlainTextEdit(this);
	/* TAB MOVES ON from the note, which would type it, to its Save and
	 * the rest (sec 2045). */
	m_body->setTabChangesFocus(true);
	/* AN ITEM's FIELDS AS ROWS, sec 1634, in a scroller -- an entry may
	 * hold many -- with Add field, and the lines a click away. */
	{
		auto *scroller = new QScrollArea(this);
		auto *bar = new qtkit_flow_layout(nullptr, -1, -1, -1);

		m_fields = new QWidget(scroller);
		m_fields->setObjectName(QStringLiteral("item_fields"));
		m_fields->setLayout(new QVBoxLayout());
		static_cast<QVBoxLayout *>(m_fields->layout())->addStretch(1);
		scroller->setWidget(m_fields);
		scroller->setWidgetResizable(true);
		scroller->hide();
		m_fields_area = scroller;
		m_fields_bar = new QWidget(this);
		m_add_field = new QPushButton(QStringLiteral("Add field"), m_fields_bar);
		m_as_lines = new QPushButton(QStringLiteral("Edit as lines"), m_fields_bar);
		m_add_field->setObjectName(QStringLiteral("add_field"));
		m_task_done = new QPushButton(QStringLiteral("Mark done"), m_fields_bar);
		m_task_done->setObjectName(QStringLiteral("task_done"));
		bar->addWidget(m_task_done);
		m_as_lines->setObjectName(QStringLiteral("as_lines"));
		bar->addWidget(m_add_field);
		bar->addWidget(m_as_lines);
		m_fields_bar->setLayout(bar);
		m_fields_bar->hide();
		connect(m_add_field, &QPushButton::clicked, this, [this]() { add_field_row(0, 0, QString(), QString()); });
		connect(m_task_done, &QPushButton::clicked, this,
		        [this]() { mark_done(m_task_done->text() == QStringLiteral("Mark done")); });
		connect(m_as_lines, &QPushButton::clicked, this, [this]() {
			if (m_lines_shown) {
				m_lines_shown = false;
				m_rows_text.clear();
				m_rows_note.clear();
				rows_from_lines();
			} else {
				m_lines_shown = true;
			}
			show_item_form();
		});
		/* TITLE, THEN TEXT, the title being one line. */
		m_drafts = new fzn_draft_keeper(&m_rpc->c, [this]() {
			keep_draft();
			return m_draft_title.isEmpty() && m_draft_body.isEmpty()
			               ? QString()
			               : m_draft_title + QLatin1Char('\n') + m_draft_body;
		}, this, [this](const QString &both) {
			const int line = both.indexOf(QLatin1Char('\n'));

			m_draft_title = line < 0 ? both : both.left(line);
			m_draft_body = line < 0 ? QString() : both.mid(line + 1);
			if (m_drafting) {
				m_title->setText(m_draft_title);
				m_body->setPlainText(m_draft_body);
			}
		});
		{
			const QString was = m_drafts->open(QStringLiteral("note"));
			const int line = was.indexOf(QLatin1Char('\n'));

			m_draft_title = line < 0 ? was : was.left(line);
			m_draft_body = line < 0 ? QString() : was.mid(line + 1);
		}
		m_edits = new fzn_draft_keeper(&m_rpc->c, [this]() { return edit_typed(); }, this,
		                               [this](const QString &kept) { edit_back(kept); });
		connect(m_title, &QLineEdit::textEdited, this, [this]() { (m_drafting ? m_drafts : m_edits)->edited(); });
		connect(m_labels, &QLineEdit::textEdited, this, [this]() {
			if (!m_drafting)
				m_edits->edited();
		});
		connect(qGuiApp, &QGuiApplication::applicationStateChanged, this, [this](Qt::ApplicationState s) {
			if (s == Qt::ApplicationSuspended || s == Qt::ApplicationHidden)
				save_if_edited();
		});
		connect(m_body, &QPlainTextEdit::textChanged, this, [this]() {
			if (!m_syncing)
				(m_drafting ? m_drafts : m_edits)->edited();
			/* LINES SET WHILE THE ROWS SHOW -- a note opened, a refresh --
			 * are the rows' to show. */
			if (m_item_type && !m_lines_shown && !m_syncing && rows_stale())
				rows_from_lines();
		});
	}
	/* A MAIL's ATTACHMENTS, sec 1643: the text says nothing of them. */
	{
		/* A ROW THAT WRAPS, and a chooser no wider than a short name: an
		 * invitation's `invite.ics (text/calendar, 235 bytes)` beside its
		 * two buttons was wider than a 1080 px phone, and the whole
		 * notebook scrolled sideways (fuzzypickles, inbox
		 * 20261204T1300Z). The chooser's list still shows each whole. */
		auto *row = new qtkit_flow_layout(nullptr, -1, -1, -1);

		m_parts_bar = new QWidget(this);
		m_parts_bar->setObjectName(QStringLiteral("mail_parts_bar"));
		m_parts = new fzn_combo_box(m_parts_bar);
		m_parts->setObjectName(QStringLiteral("mail_parts"));
		m_parts->setAccessibleName(QStringLiteral("Attachments"));
		m_parts->setSizeAdjustPolicy(QComboBox::AdjustToMinimumContentsLengthWithIcon);
		m_parts->setMinimumContentsLength(16);
		m_save_part = new QPushButton(QStringLiteral("Save attachment..."), m_parts_bar);
		m_save_part->setObjectName(QStringLiteral("save_part"));
		/* ADD TO CALENDAR, sec 1666: shown for an invitation's
		 * calendar or a card only. */
		m_import_part = new QPushButton(QStringLiteral("Add to calendar"), m_parts_bar);
		m_import_part->setObjectName(QStringLiteral("import_part"));
		m_import_part->hide();
		row->addWidget(m_parts);
		row->addWidget(m_import_part);
		row->addWidget(m_save_part);
		m_parts_bar->setLayout(row);
		m_parts_bar->hide();
		m_under = new QPushButton(this);
		m_under->setObjectName(QStringLiteral("under_note"));
		m_under->hide();
		connect(m_save_part, &QPushButton::clicked, this, [this]() { save_part(m_parts->currentIndex(), QString()); });
		connect(m_import_part, &QPushButton::clicked, this, [this]() { import_part(m_parts->currentIndex()); });
		connect(m_parts, QOverload<int>::of(&QComboBox::currentIndexChanged), this,
		        [this](int) { show_import_part(); });
	}
	m_new_note = new QPushButton(QStringLiteral("New note"), this);
	m_new_folder = new QPushButton(QStringLiteral("New folder"), this);
	/* AN ADDRESS-BOOK ENTRY, sec 1624: named like a new note, its fields
	 * then typed as lines. */
	m_new_person = new QPushButton(QStringLiteral("New person"), this);
	m_new_event = new QPushButton(QStringLiteral("New event"), this);
	m_new_task = new QPushButton(QStringLiteral("New task"), this);
	m_save = new QPushButton(QStringLiteral("Save"), this);
	m_trash_button = new QPushButton(QStringLiteral("Trash"), this);
	m_trash_button->setObjectName(QStringLiteral("trash_note"));
	m_restore = new QPushButton(QStringLiteral("Restore"), this);
	m_empty = new QPushButton(QStringLiteral("Empty trash"), this);
	m_empty->setObjectName(QStringLiteral("empty_trash"));
	m_new_folder->setObjectName(QStringLiteral("new_folder"));
	/* THE CONFIRMATION, a notice bar under the trash row. */
	m_empty_bar = new QWidget(this);
	m_empty_bar->setObjectName(QStringLiteral("empty_trash_bar"));
	{
		/* THE QUESTION OVER ITS ANSWERS, sec 2370: beside them, with large letters on a phone, it
		 * was a word or two to a line and ran under what is below it. */
		auto *bar = new QVBoxLayout(m_empty_bar);
		auto *answers = new qtkit_flow_layout(nullptr, 0, -1, -1);
		fzn_no_margins(bar);
		auto *note = fzn_plain_label(QStringLiteral("Empty the trash? Its notes, and the files "
		                                       "attached to them that nothing else keeps, are "
		                                       "erased on every node that holds them, and this "
		                                       "cannot be undone."),
		                        m_empty_bar);
		auto *cancel = new QPushButton(QStringLiteral("Cancel"), m_empty_bar);

		note->setWordWrap(true);
		m_empty_confirm = new QPushButton(QStringLiteral("Empty trash"), m_empty_bar);
		m_empty_confirm->setObjectName(QStringLiteral("empty_trash_confirm"));
		cancel->setObjectName(QStringLiteral("empty_trash_cancel"));
		/* SPOKEN APART from the button that opened the bar, sec 1120. */
		m_empty_confirm->setAccessibleName(QStringLiteral("Erase the trash's notes everywhere"));
		cancel->setAccessibleName(QStringLiteral("Keep the trash"));
		bar->addWidget(note);
		answers->addWidget(m_empty_confirm);
		answers->addWidget(cancel);
		bar->addLayout(answers);
		connect(m_empty_confirm, &QPushButton::clicked, this, [this]() {
			m_empty_bar->hide();
			empty_trash();
		});
		connect(cancel, &QPushButton::clicked, m_empty_bar, &QWidget::hide);
	}
	m_empty_bar->hide();
	/* A NEW FOLDER'S NAME, asked in a row of its own. */
	m_folder_row = new QWidget(this);
	m_folder_row->setObjectName(QStringLiteral("new_folder_row"));
	{
		auto *row = new QHBoxLayout(m_folder_row);
		fzn_no_margins(row);
		auto *cancel = new QPushButton(QStringLiteral("Cancel"), m_folder_row);

		m_folder_name = new QLineEdit(m_folder_row);
		m_folder_name->setPlaceholderText(QStringLiteral("Folder name"));
		m_folder_name->setObjectName(QStringLiteral("new_folder_name"));
		cancel->setAccessibleName(QStringLiteral("Cancel the new folder"));
		m_folder_create = new QPushButton(QStringLiteral("Create"), m_folder_row);
		m_folder_create->setObjectName(QStringLiteral("new_folder_create"));
		m_folder_create->setEnabled(false);
		cancel->setObjectName(QStringLiteral("new_folder_cancel"));
		row->addWidget(m_folder_name, 1);
		row->addWidget(m_folder_create);
		row->addWidget(cancel);
		connect(m_folder_name, &QLineEdit::textChanged, this, [this](const QString &t) {
			m_folder_create->setEnabled(!t.trimmed().isEmpty());
		});
		auto create = [this]() {
			QString name = m_folder_name->text().trimmed();

			if (name.isEmpty())
				return;
			if (new_folder(name)) {
				m_folder_name->clear();
				m_folder_row->hide();
			}
		};
		connect(m_folder_create, &QPushButton::clicked, this, create);
		qtkit_enter_key(m_folder_name, Qt::EnterKeyDone);
		connect(m_folder_name, &QLineEdit::returnPressed, this, create);
		connect(cancel, &QPushButton::clicked, this, [this]() {
			m_folder_name->clear();
			m_folder_row->hide();
		});
	}
	m_folder_row->hide();
	m_import = new QPushButton(QStringLiteral("Import"), this);
	m_export = new QPushButton(QStringLiteral("Export"), this);
	m_export->setToolTip(QStringLiteral("Write this folder's mail, address book or calendar to a file"));
	m_attach = new QPushButton(QStringLiteral("Attach file"), this);
	m_fetch_file = new QPushButton(QStringLiteral("Fetch file"), this);
	m_save_file = new QPushButton(QStringLiteral("Save file as..."), this);
	m_new_list = new QPushButton(QStringLiteral("New list"), this);
	m_item_text = new QLineEdit(this);
	m_item_text->setObjectName(QStringLiteral("item_text"));
	m_item_text->setPlaceholderText(QStringLiteral("New item"));
	m_add_item = new QPushButton(QStringLiteral("Add item"), this);
	m_toggle = new QPushButton(QStringLiteral("Tick / untick"), this);
	m_remove_item = new QPushButton(QStringLiteral("Remove item"), this);
	m_change_item = new QPushButton(tr("Change item"), this);
	m_change_item->setObjectName(QStringLiteral("change_item"));
	m_change_item->setToolTip(tr("Put the words of the item at the cursor in the field, to be changed"));
	m_body->viewport()->installEventFilter(this);
	m_cut_button = new QPushButton(QStringLiteral("Cut"), this);
	m_move_here = new QPushButton(QStringLiteral("Move here"), this);
	auto *item_row = new qtkit_flow_layout(nullptr, -1, -1, -1);
	m_share_to = new fzn_combo_box(this);
	/* FOR A GROUP, WHETHER A LATER MEMBER GETS WHAT CAME BEFORE, sec 986:
	 * the group's own setting until somebody chooses, and that is a choice
	 * too -- it follows the group if the group's changes. */
	m_backfill = new fzn_combo_box(this);
	m_backfill->addItem(QStringLiteral("Later members: as the group says"), -1);
	m_backfill->addItem(QStringLiteral("Later members: get earlier notes"), 1);
	m_backfill->addItem(QStringLiteral("Later members: new notes only"), 0);
	m_backfill->setVisible(false);
	m_share = new QPushButton(QStringLiteral("Share"), this);
	m_unshare = new QPushButton(QStringLiteral("Unshare"), this);
	m_shared_with = fzn_plain_label(this);
	m_shared_with->setWordWrap(true);
	m_warning = fzn_plain_label(QStringLiteral("Sharing sends this note and everything below it to "
	                                      "the contact, and keeps sending changes. In a list "
	                                      "they can tick items and add to it. Unsharing "
	                                      "stops what comes next; what they already fetched "
	                                      "stays with them."),
	                       this);
	m_warning->setWordWrap(true);
	/* THE HISTORY, sec 603: the current version first, then each earlier
	 * one, newest first, as a person looks back. */
	m_history_day = new fzn_combo_box(this);
	m_history_day->setObjectName(QStringLiteral("history_day"));
	m_history = new fzn_combo_box(this);
	m_history->setObjectName(QStringLiteral("history"));
	m_restore_version = new QPushButton(QStringLiteral("Restore this version"), this);
	m_keep_version = new QPushButton(tr("Keep this version"), this);
	m_keep_version->setObjectName(QStringLiteral("keep_version"));
	m_keep_version->setToolTip(tr("Make this version the note; the other one goes to its history"));
	m_keep_version->hide();
	/* ACCESSIBLE NAMES, sec 983: a screen reader names a button by its
	 * text, and every field, list and chooser here by nothing at all
	 * without these. */
	m_trees->setAccessibleName(QStringLiteral("Whose notes"));
	m_item_said = fzn_plain_label(this);
	m_item_said->setObjectName(QStringLiteral("item_said"));
	m_item_said->setWordWrap(true);
	m_item_said->hide();
	qtkit_announce_changes(m_item_said);
	m_list->setAccessibleName(QStringLiteral("Notes"));
	m_title->setAccessibleName(QStringLiteral("Title"));
	m_body->setAccessibleName(QStringLiteral("Text"));
	m_folder_name->setAccessibleName(QStringLiteral("Folder name"));
	m_item_text->setAccessibleName(QStringLiteral("New item"));
	m_share_to->setAccessibleName(QStringLiteral("Share with"));
	m_history_day->setAccessibleName(QStringLiteral("Day of an earlier version"));
	m_history->setAccessibleName(QStringLiteral("Earlier version"));
	m_backfill->setAccessibleName(QStringLiteral("What a later group member gets"));
	m_restore_version->setObjectName(QStringLiteral("restore_version"));
	auto *history_row = new qtkit_flow_layout(nullptr, -1, -1, -1);

	history_row->addWidget(fzn_plain_label(QStringLiteral("History"), this));
	history_row->addWidget(m_history_day);
	history_row->addWidget(m_history);
	history_row->addWidget(m_restore_version);
	history_row->addWidget(m_keep_version);

	top->addWidget(m_trees);
	top->addWidget(m_up);
	top->addWidget(m_location, 1);
	edit_row->addWidget(m_new_note);
	edit_row->addWidget(m_new_folder);
	edit_row->addWidget(m_new_person);
	edit_row->addWidget(m_new_event);
	edit_row->addWidget(m_new_task);
	edit_row->addWidget(m_new_list);
	edit_row->addWidget(m_save);
	item_row->addWidget(m_item_text);
	item_row->addWidget(m_add_item);
	item_row->addWidget(m_toggle);
	item_row->addWidget(m_change_item);
	item_row->addWidget(m_remove_item);
	edit_row->addWidget(m_import);
	edit_row->addWidget(m_export);
	edit_row->addWidget(m_attach);
	edit_row->addWidget(m_fetch_file);
	edit_row->addWidget(m_save_file);
	trash_row->addWidget(m_show_trash);
	trash_row->addWidget(m_trash_button);
	trash_row->addWidget(m_restore);
	trash_row->addWidget(m_empty);
	trash_row->addWidget(m_show_archived);
	trash_row->addWidget(m_pin);
	trash_row->addWidget(m_archive);
	trash_row->addWidget(m_cut_button);
	trash_row->addWidget(m_move_here);
	share_row->addWidget(m_share_to);
	share_row->addWidget(m_backfill);
	share_row->addWidget(m_share);
	share_row->addWidget(m_unshare);
	outer->addLayout(top);
	/* LONG WORK'S STOP, beside what it says (sec 1710): shown while it runs. */
	m_work = new fzn_long_work(this);
	m_stop = new QPushButton(QStringLiteral("Stop"), this);
	m_stop->hide();
	connect(m_stop, &QPushButton::clicked, this, [this]() { stop(); });
	{
		auto *said = new QHBoxLayout();
		said->addWidget(m_status, 1);
		said->addWidget(m_stop);
		outer->addLayout(said);
	}
	outer->addWidget(m_list, 1);
	outer->addLayout(trash_row);
	outer->addWidget(m_empty_bar);
	outer->addWidget(m_photo);
	outer->addWidget(m_title);
	outer->addWidget(m_labels);
	outer->addWidget(m_body, 1);
	outer->addWidget(m_item_said);
	outer->addWidget(m_fields_area, 1);
	outer->addWidget(m_fields_bar);
	outer->addWidget(m_parts_bar);
	outer->addWidget(m_under, 0, Qt::AlignLeft);
	/* A ROW WHERE WHAT IT ACTS ON IS (sec 1705's second pass): history
	 * and sharing while a note or folder is open, a checklist's items
	 * while a list is -- as the fields and attachments already were.
	 * Shown always, greyed, they made a phone's notebook 957 px tall,
	 * most of it buttons that could do nothing. */
	m_history_bar = new QWidget(this);
	m_history_bar->setObjectName(QStringLiteral("history_bar"));
	m_history_bar->setLayout(history_row);
	m_item_bar = new QWidget(this);
	m_item_bar->setObjectName(QStringLiteral("item_bar"));
	m_item_bar->setLayout(item_row);
	m_share_bar = new QWidget(this);
	m_share_bar->setObjectName(QStringLiteral("share_bar"));
	m_share_bar->setLayout(share_row);
	outer->addWidget(m_history_bar);
	outer->addWidget(m_item_bar);
	outer->addLayout(edit_row);
	outer->addWidget(m_folder_row);
	outer->addWidget(m_warning);
	outer->addWidget(m_share_bar);
	outer->addWidget(m_shared_with);

	connect(m_trees, QOverload<int>::of(&QComboBox::currentIndexChanged), this, [this](int) {
		if (!m_updating)
			open_tree(m_trees->currentData().toString());
	});
	connect(m_up, &QPushButton::clicked, this, [this]() { ascend(); });
	connect(m_under, &QPushButton::clicked, this, [this]() { go_under(); });
	/* ONE TAP ENTERS A FOLDER (sec 1651, sec 1496's rule), and Enter;
	 * activation alone wanted a double tap on a phone. The activation a
	 * double click brings after its first click entered it is swallowed:
	 * the list it would act on is the folder's own. */
	connect(m_list, &QListWidget::itemClicked, this, [this](QListWidgetItem *item) {
		if (item && item->data(ROLE_TYPE).toInt() == FZN_NOTE_TYPE_FOLDER) {
			m_entered_at = QDateTime::currentMSecsSinceEpoch();
			descend(item->data(ROLE_ID).toString(), item->data(ROLE_TITLE).toString());
		}
	});
	connect(m_list, &QListWidget::itemActivated, this, [this](QListWidgetItem *item) {
		if (QDateTime::currentMSecsSinceEpoch() - m_entered_at <= QApplication::doubleClickInterval())
			return;
		if (item && item->data(ROLE_TYPE).toInt() == FZN_NOTE_TYPE_FOLDER)
			descend(item->data(ROLE_ID).toString(), item->data(ROLE_TITLE).toString());
	});
	connect(m_list, &QListWidget::currentItemChanged, this,
	        [this](QListWidgetItem *item, QListWidgetItem *) {
		        if (!m_updating && item)
			        open_version(item->data(ROLE_ID).toString(), item->data(ROLE_ROW).toInt());
	        });
	/* A SCREEN READER CHOOSES TOO, sec 1423: its double tap only selects --
	 * the note opens as it becomes current, and a folder is entered, the
	 * one way a double tap has to do what activation does. */
	qtkit_choose_by_screen_reader(m_list, [this](const QModelIndex &at) {
		QListWidgetItem *item = m_list->item(at.row());

		if (item && item->data(ROLE_TYPE).toInt() == FZN_NOTE_TYPE_FOLDER)
			descend(item->data(ROLE_ID).toString(), item->data(ROLE_TITLE).toString());
	});
	connect(m_show_trash, &QCheckBox::toggled, this, [this](bool on) { show_trash(on); });
	connect(m_show_archived, &QCheckBox::toggled, this,
	        [this](bool on) { show_archived(on); });
	connect(m_pin, &QPushButton::clicked, this,
	        [this]() { pin(!(m_flags & FZN_NOTE_FLAG_PINNED)); });
	connect(m_archive, &QPushButton::clicked, this,
	        [this]() { archive(!(m_flags & FZN_NOTE_FLAG_ARCHIVED)); });
	connect(m_save, &QPushButton::clicked, this, [this]() { save(); });
	/* THE TITLE TAKES THE FOCUS of a note just made (fuzzypickles' walk:
	 * left on the button, a keyboard's next keys went nowhere), its
	 * placeholder chosen so typing replaces it. */
	auto focus_title = [this](const QString &placeholder) { start_in_title(placeholder); };
	connect(m_new_note, &QPushButton::clicked, this, [this, focus_title]() {
		if (new_note_typed())
			focus_title(QStringLiteral("Untitled"));
	});
	connect(m_new_folder, &QPushButton::clicked, this, [this]() { ask_new_folder(); });
	connect(m_new_person, &QPushButton::clicked, this, [this, focus_title]() {
		if (new_person(draft_title_or(QStringLiteral("Unnamed")))) {
			m_draft_title.clear();
			focus_title(QStringLiteral("Unnamed"));
		}
	});
	connect(m_new_event, &QPushButton::clicked, this, [this, focus_title]() {
		if (new_event(draft_title_or(QStringLiteral("Untitled event")))) {
			m_draft_title.clear();
			focus_title(QStringLiteral("Untitled event"));
		}
	});
	connect(m_new_task, &QPushButton::clicked, this, [this, focus_title]() {
		if (new_task(draft_title_or(QStringLiteral("Untitled task")))) {
			m_draft_title.clear();
			focus_title(QStringLiteral("Untitled task"));
		}
	});
	connect(m_trash_button, &QPushButton::clicked, this, [this]() { trash(); });
	connect(m_new_list, &QPushButton::clicked, this,
	        [this, focus_title]() {
		        if (new_list(draft_title_or(QStringLiteral("New list")))) {
			        m_draft_title.clear();
			        focus_title(QStringLiteral("New list"));
		        }
	        });
	connect(m_add_item, &QPushButton::clicked, this, [this]() { item_entered(); });
	connect(m_item_text, &QLineEdit::returnPressed, this, [this]() { item_entered(); });
	connect(m_change_item, &QPushButton::clicked, this,
	        [this]() { change_item_started(m_body->textCursor().blockNumber()); });
	/* THE ITEM AT THE CURSOR: one line of the body is one item. */
	connect(m_toggle, &QPushButton::clicked, this,
	        [this]() { toggle_item(m_body->textCursor().blockNumber()); });
	connect(m_remove_item, &QPushButton::clicked, this,
	        [this]() { remove_item(m_body->textCursor().blockNumber()); });
	connect(m_cut_button, &QPushButton::clicked, this, [this]() { cut(); });
	connect(m_move_here, &QPushButton::clicked, this, [this]() { move_here(); });
	connect(m_restore, &QPushButton::clicked, this, [this]() { restore(); });
	connect(m_empty, &QPushButton::clicked, this, [this]() { ask_empty_trash(); });
	connect(m_attach, &QPushButton::clicked, this, [this]() {
		/* THE FOLDER AS IT WAS WHEN ASKED, sec 2199: a host goes on behind
		 * the dialog, and may open another meanwhile. */
		const QPointer<fzn_notebook_view> here(this);
		const QString to = attach_to();
		const QString path = QFileDialog::getOpenFileName(this, QStringLiteral("Attach a file"));

		if (here && !path.isEmpty())
			attach_file(path, to);
	});
	connect(m_fetch_file, &QPushButton::clicked, this, [this]() { fetch_attachment(); });
	connect(m_save_file, &QPushButton::clicked, this, [this]() {
		/* THE FILE NAMED IN THE DIALOG, whatever is shown behind it now. */
		const QPointer<fzn_notebook_view> here(this);
		const QString ref = m_ref;
		const QString path = QFileDialog::getSaveFileName(this, QStringLiteral("Save the file as"),
		                                                  m_title->text());

		if (here && !path.isEmpty())
			save_attachment(path, ref);
	});
	connect(m_import, &QPushButton::clicked, this, [this]() {
		/* INTO THE FOLDER OPEN WHEN ASKED, sec 2209, as Attach: this view goes on behind
		 * the dialog, and may open another meanwhile. */
		const QPointer<fzn_notebook_view> here(this);
		const QString to = parent_id();
		QString path;

#ifndef Q_OS_ANDROID
		/* A FOLDER TOO, as another notes program writes one, sec 2195: a
		 * file dialog chooses one or the other. A phone's gives no
		 * folder a node could read. */
		QMenu menu;
		menu.addAction(tr("A file..."));
		QAction *const folder = menu.addAction(tr("A folder of notes..."));
		QAction *const chosen = fzn_menu_exec(&menu, m_import, m_import->mapToGlobal(QPoint(0, m_import->height())));
		if (!here || !chosen)
			return;
		if (chosen == folder)
			path = QFileDialog::getExistingDirectory(this, tr("Import a folder of notes"));
		else
#endif
			path = QFileDialog::getOpenFileName(
			        this, QStringLiteral("Import notes"), QString(),
			        qtkit_name_filter(tr("Notes, address books, calendars and mail "
			                             "(*.md *.markdown *.txt *.json *.ics *.vcf *.eml *.mbox)")
			                          + QStringLiteral(";;") + tr("All files (*)")));
		if (here && !path.isEmpty())
			import_file(path, to);
	});
	/* THE KIND THE FOLDER HOLDS MOST OF OFFERED FIRST; the filter chosen
	 * says which is written, a phone's picked document having no name of
	 * its own to read it from. */
	connect(m_export, &QPushButton::clicked, this, [this]() {
		static const char *const filters[] = { "Mail (*.mbox)", "Address book (*.vcf)", "Calendar (*.ics)" };
		static const char *const suffixes[] = { "mbox", "vcf", "ics" };
		QStringList all;
		QString chosen;
		/* THE FOLDER OPEN WHEN ASKED, sec 2209, by its id and its name. */
		const QPointer<fzn_notebook_view> here(this);
		const QString from = parent_id(), name = folder_name();
		const int kind = export_kind();
		int i;

#ifndef Q_OS_ANDROID
		/* EVERYTHING IN IT, OR WHAT IS OF ONE KIND, sec 2195: notes, lists
		 * and files had no way out. */
		QMenu menu;
		QAction *const every = menu.addAction(tr("Everything here, as files in a folder..."));
		menu.addAction(tr("Only mail, people or a calendar, in one file..."));
		QAction *const how = fzn_menu_exec(&menu, m_export, m_export->mapToGlobal(QPoint(0, m_export->height())));
		if (!here || !how)
			return;
		if (how == every) {
			const QString dir = QFileDialog::getExistingDirectory(this, tr("Export to a new folder in"));

			if (here && !dir.isEmpty())
				export_files(dir, from, name);
			return;
		}
#endif
		chosen = QString::fromLatin1(filters[kind]);
		for (i = 0; i < 3; i++)
			all << QString::fromLatin1(filters[i]);
		const QString path = QFileDialog::getSaveFileName(
		        this, QStringLiteral("Export this folder"),
		        QStringLiteral("%1.%2").arg(name.isEmpty() ? QStringLiteral("notes") : name,
		                                    QString::fromLatin1(suffixes[kind])),
		        all.join(QStringLiteral(";;")), &chosen);

		if (here && !path.isEmpty())
			export_folder(path, (int)all.indexOf(chosen) < 0 ? kind : (int)all.indexOf(chosen), from);
	});
	/* A DAY PICKED SHOWS ITS NEWEST VERSION; "Current version" the note. */
	connect(m_history_day, QOverload<int>::of(&QComboBox::currentIndexChanged), this,
	        [this](int at) {
		        QString day = m_history_day->itemData(at).toString();
		        int i, newest = -1;

		        if (m_updating || at < 0)
			        return;
		        for (i = 0; i < m_version_items.size(); i++)
			        if (version_day(m_version_items[i]) == day)
				        newest = i;
		        view_version(day.isEmpty() ? -1 : newest);
	        });
	connect(m_history, QOverload<int>::of(&QComboBox::currentIndexChanged), this,
	        [this](int at) {
		        if (!m_updating && at >= 0)
			        view_version(m_history->itemData(at).toInt());
	        });
	connect(m_restore_version, &QPushButton::clicked, this, [this]() { restore_version(); });
	connect(m_keep_version, &QPushButton::clicked, this, [this]() { keep_version(); });
	/* WHOM SHARE GIVES TO, chosen, kept by key across a refill (sec 2029). */
	connect(m_share_to, qOverload<int>(&QComboBox::currentIndexChanged), this, [this](int at) {
		if (m_share_filling || at < 0)
			return;
		m_share_pick = m_share_to->itemData(at).toString();
		m_share_pick_name = m_share_to->itemText(at);
	});
	connect(m_share, &QPushButton::clicked, this, [this]() {
		/* THE ONE CHOSEN NOT IN THE LIST JUST READ: nobody is chosen, and
		 * Share says so rather than giving to whoever stands first. */
		if (m_share_to->currentIndex() < 0) {
			fail(m_share_pick_name.isEmpty()
			             ? tr("Choose whom to share with.")
			             : tr("Not shared: %1 was not in the list just read. Choose again.")
			                       .arg(fzn_own_way(m_share_pick_name)));
			return;
		}
		share_with(m_share_to->currentText(), m_backfill->currentData().toInt());
	});
	connect(m_share_to, &QComboBox::currentTextChanged, this, [this](const QString &to) {
		m_backfill->setVisible(to.startsWith(QLatin1Char('@')));
	});
	connect(m_unshare, &QPushButton::clicked, this,
	        [this]() { unshare_with(m_share_to->currentText()); });
	refresh();
	fzn_tab_as_read(this);
}

fzn_notebook_view::~fzn_notebook_view()
{
	save_if_edited();
	m_drafts->keep();
	m_edits->keep();
	delete m_drafts;
	delete m_edits;
	delete m_rpc;
}

bool fzn_notebook_view::edited() const
{
	if (m_drafting || m_open.isEmpty() || m_read_note != m_open || shared() || m_title->isReadOnly())
		return false;
	return m_title->text() != m_title_read || (!m_labels->isReadOnly() && m_labels->text() != m_labels_read)
	       || (m_body->isEnabled() && !m_body->isReadOnly() && m_body->toPlainText() != m_body_read);
}

void fzn_notebook_view::save_if_edited()
{
	if (edited())
		(void)save();
}

/* THE VERSION, THE TITLE, THE LABELS, then the text: empty where nothing is
 * typed that the note does not have. */
QString fzn_notebook_view::edit_typed() const
{
	if (!edited())
		return QString();
	const bool text = m_body->isEnabled() && !m_body->isReadOnly();
	return QStringLiteral("%1\n%2\n%3\n%4")
	        .arg(QString::fromLatin1(m_seen.toHex()), m_title->text(), m_labels->text(),
	             text ? m_body->toPlainText() : QString());
}

/* AN EDIT THE PROGRAM ENDED OVER, back in its note as it was left: a phone
 * stops a program behind the person, and Save was never pressed. Over the
 * version it began at, so a change from another device since is kept beside it. */
void fzn_notebook_view::edit_back(const QString &kept)
{
	const QString seen = kept.section(QLatin1Char('\n'), 0, 0), title = kept.section(QLatin1Char('\n'), 1, 1),
	              labels = kept.section(QLatin1Char('\n'), 2, 2), text = kept.section(QLatin1Char('\n'), 3);

	if (kept.isEmpty() || m_open.isEmpty() || m_read_note != m_open || m_title->isReadOnly())
		return;
	m_title->setText(title);
	if (!m_labels->isReadOnly())
		m_labels->setText(labels);
	if (m_body->isEnabled() && !m_body->isReadOnly())
		m_body->setPlainText(text);
	if (!edited())
		return;
	if (QByteArray::fromHex(seen.toLatin1()).size() == 16)
		m_seen = QByteArray::fromHex(seen.toLatin1());
	set_status(tr("What you typed here and had not saved is back. Save keeps it."));
}

bool fzn_notebook_view::leave_edit()
{
	if (!edited())
		return true;
	/* SAVED, as a closed window saves it (sec 1760): the note's history
	 * keeps what was there before. Refused, the edit stays open, said. */
	if (save())
		return true;
	set_status(tr("%1 Your edit stays open, not yet saved.").arg(m_status->text()));
	return false;
}

void fzn_notebook_view::keep_item_at(const QStringList &items, const QString &item, int line, int column)
{
	int best = -1;

	if (items.isEmpty() || line < 0)
		return;
	for (int k = 0; k < items.size(); k++)
		if (items[k].mid(4) == item && (best < 0 || qAbs(k - line) < qAbs(best - line)))
			best = k;
	if (best < 0)
		best = qMin(line, (int)items.size() - 1);
	QTextCursor at(m_body->document()->findBlockByNumber(best));

	at.movePosition(QTextCursor::NextCharacter, QTextCursor::MoveAnchor, qMin(column, (int)items[best].size()));
	m_body->setTextCursor(at);
}

void fzn_notebook_view::answer_binary(int (*answer)(void *ctx, const uint8_t *msg, size_t len, uint8_t *reply,
                                                    size_t reply_cap, size_t *reply_len),
                                      void *ctx)
{
	m_rpc->c.binary_answer = answer;
	m_rpc->c.binary_ctx = ctx;
}

/* ---- asking -------------------------------------------------------------- */

int fzn_notebook_view::ask(const QString &line, QString *detail)
{
	char reply[REPLY_CAP];
	const uint8_t *d = nullptr;
	size_t len, d_len = 0;
	QByteArray bytes = line.toUtf8();
	fzn_reply_t kind;

	if (detail)
		detail->clear();
	if (!m_ask || bytes.size() >= (int)FZN_REQUEST_MAX || bytes.contains('\n'))
		return 0;
	len = m_ask(m_ask_ctx, bytes.constData(), reply, sizeof(reply));
	if (len == 0u || len >= sizeof(reply)) {
		m_answered = false;
		return -1;
	}
	m_answered = true;
	while (len && (reply[len - 1u] == '\n' || reply[len - 1u] == '\r'))
		len--;
	kind = fzn_reply_of((const uint8_t *)reply, len, &d, &d_len);
	if (detail && d)
		*detail = QString::fromUtf8((const char *)d, (int)d_len);
	return kind == FZN_REPLY_OK ? 1 : 0;
}

void fzn_notebook_view::on_event(const QString &subject, const QString &name)
{
	QString detail, title;

	if (subject != QStringLiteral("alarm") || name.size() != 64)
		return;
	/* THE TITLE by the line verb every host answers: `TYPE FLAGS CREATED
	 * EDITED PARENT blob|pending LEN REACHABLE CONTESTED TITLE`. */
	if (ask(QStringLiteral("get note %1").arg(name), &detail) == 1)
		title = unescape(detail.section(QLatin1Char(' '), 9));
	const QString line = QStringLiteral("Alarm: %1").arg(title.isEmpty() ? QStringLiteral("(untitled)") : title);
	say(line);
	set_status(line);
	if (m_alarm)
		m_alarm(name, title);
}

void fzn_notebook_view::show_parts(bool mail)
{
	std::vector<fzn_rpc_mail_part_t> parts;
	size_t total = 0;
	const QByteArray idb = QByteArray::fromHex(m_open.toLatin1());

	if (!mail || idb.size() != 32) {
		m_parts_bar->hide();
		m_parts_note.clear();
		return;
	}
	if (m_parts_note == m_open)
		return;
	m_parts_note = m_open;
	m_parts->clear();
	m_part_names.clear();
	m_part_types.clear();
	if (fzn_gui_every(parts, [this, &idb, &total](fzn_rpc_mail_part_t *rows, size_t room, size_t *n) {
		    return fzn_rpc_note_parts(&m_rpc->c, reinterpret_cast<const uint8_t *>(idb.constData()), rows, room, n,
		                              &total);
	    }) != FZN_RPC_OK
	    || parts.empty()) {
		m_parts_bar->hide();
		return;
	}
	for (size_t i = 0; i < parts.size(); i++) {
		const QString name = QString::fromUtf8(parts[i].name, (int)parts[i].name_len);

		m_part_names << name;
		m_part_types << QString::fromUtf8(parts[i].type).toLower();
		m_parts->addItem(QStringLiteral("%1 (%2, %3)")
		                         .arg(name.isEmpty() ? QStringLiteral("unnamed") : name,
		                              QString::fromUtf8(parts[i].type),
		                              parts[i].size == FZN_RPC_PART_SIZE_UNKNOWN ? QStringLiteral("size not known here")
		                                                                         : fzn_size_words(parts[i].size)));
	}
	m_parts_bar->show();
	show_import_part();
}

void fzn_notebook_view::show_under(bool note)
{
	const QByteArray idb = QByteArray::fromHex(m_open.toLatin1());
	const QByteArray key = QByteArray::fromHex(m_sharer_keys.value(m_tree, m_tree).toLatin1());

	if (!note || idb.size() != 32 || (shared() && key.size() != 32)) {
		m_under->hide();
		m_under_note.clear();
		return;
	}
	if (m_under_note == m_open)
		return;
	m_under_note = m_open;

	static fzn_rpc_notes_list_resp_t held;
	int files = 0, others = 0;

	held.count = 0;
	if (fzn_rpc_notes_list(&m_rpc->c, reinterpret_cast<const uint8_t *>(idb.constData()),
	                       shared() ? reinterpret_cast<const uint8_t *>(key.constData()) : nullptr, 0, &held)
	    == FZN_RPC_OK)
		for (size_t i = 0; i < held.count; i++)
			if (!(held.entries[i].flags & FZN_NOTE_FLAG_TRASHED))
				(held.entries[i].content_type == FZN_NOTE_TYPE_ATTACHMENT ? files : others)++;
	fzn_rpc_notes_list_release(&held);
	m_under->setText(others ? tr("%n more under this note...", nullptr, files + others)
	                        : tr("%n file(s) with this note...", nullptr, files));
	m_under->setVisible(files + others != 0);
}

QString fzn_notebook_view::under() const { return m_under->isHidden() ? QString() : m_under->text(); }

bool fzn_notebook_view::go_under() { return !m_under->isHidden() && descend(m_open, m_title_read); }

/* A FILE GOES WITH THE NOTE BEING WRITTEN, sec 2195: under it, where the button
 * above leads to it, and so with it where it is shared, moved, trashed or taken out.
 * It lay in the folder beside the note, the two not told to belong together. Where
 * no note is open, in the folder. A note written and not yet made is made first. */
QString fzn_notebook_view::attach_to()
{
	if (m_drafting && (!m_title->text().isEmpty() || !m_body->toPlainText().isEmpty()) && !new_note_typed())
		return parent_id();
	return m_open.isEmpty() || m_open_row >= 0 || shared() || m_open_type == FZN_NOTE_TYPE_FOLDER
	                       || m_open_type == FZN_NOTE_TYPE_ATTACHMENT
	               ? parent_id()
	               : m_open;
}

/* WHAT A PART ADDS TO, by its type: a calendar, an address book, or
 * nothing an import reads. */
static QString part_adds_to(const QString &type)
{
	if (type == QLatin1String("text/calendar") || type == QLatin1String("application/ics"))
		return QStringLiteral("calendar");
	if (type == QLatin1String("text/vcard") || type == QLatin1String("text/x-vcard")
	    || type == QLatin1String("text/directory"))
		return QStringLiteral("address book");
	return QString();
}

void fzn_notebook_view::show_import_part()
{
	const QString to = part_adds_to(m_part_types.value(m_parts->currentIndex()));

	m_import_part->setText(QStringLiteral("Add to %1").arg(to));
	m_import_part->setVisible(!to.isEmpty() && !shared());
}

bool fzn_notebook_view::import_part(int index)
{
	const QByteArray idb = QByteArray::fromHex(m_open.toLatin1());
	auto *staged_part = new QTemporaryFile(fzn_staged_template("part"));
	QTemporaryFile &staged = *staged_part;
	uint64_t size = 0;

	if (!m_is_mail || shared() || idb.size() != 32 || index < 0 || index >= m_part_types.size()
	    || part_adds_to(m_part_types.value(index)).isEmpty()) {
		delete staged_part;
		return false;
	}
	/* THE NODE WRITES IT over a fresh name reserved in the cache (sec
	 * 1569), truncating it, which it then imports and the QTemporaryFile
	 * removes. */
	QString node_path;
	if (staged.open()) {
		staged.close();
		node_path = staged.fileName();
	}
	const QByteArray at = node_path.toUtf8();
	if (node_path.isEmpty()
	    || fzn_rpc_note_part_write(&m_rpc->c, reinterpret_cast<const uint8_t *>(idb.constData()), (size_t)index,
	                               at.constData(), &size)
	               != FZN_RPC_OK) {
		delete staged_part;
		fail(QStringLiteral("The attachment was not added: %1")
		             .arg(node_path.isEmpty()   ? QStringLiteral("no place to stage it")
		                  : m_rpc->c.error[0] ? QString::fromUtf8(m_rpc->c.error)
		                                      : QString::fromUtf8(fzn_gui_rpc_silent(m_rpc))));
		return false;
	}
	return import_node_path(node_path, parent_id(), staged_part);
}

bool fzn_notebook_view::save_part(int index, const QString &path)
{
	const QByteArray idb = QByteArray::fromHex(m_open.toLatin1());
	QString where = path;
	uint64_t size = 0;
	QTemporaryFile staged(fzn_staged_template("part"));

	if (!m_is_mail || idb.size() != 32 || index < 0 || index >= m_part_names.size())
		return false;
	if (where.isEmpty())
		where = QFileDialog::getSaveFileName(this, QStringLiteral("Save the attachment"), m_part_names.value(index));
	if (where.isEmpty())
		return false;
	/* THE NODE WRITES IT, sec 1643, on its own disk: a plain path made
	 * whole; a phone's picked place (a content:// URI, which the node
	 * cannot open) staged in this app's cache and copied out, sec 1532 --
	 * handed over as it was, the picker's empty document was all that
	 * reached it (fuzzypickles, inbox 20261203T1819Z). */
	if (!fzn_picked_uri(where))
		where = QFileInfo(where).absoluteFilePath();
	const QString node_path = fzn_stage_out(where, staged);
	const QByteArray at = node_path.toUtf8();
	if (node_path.isEmpty()
	    || fzn_rpc_note_part_write(&m_rpc->c, reinterpret_cast<const uint8_t *>(idb.constData()), (size_t)index,
	                               at.constData(), &size)
	               != FZN_RPC_OK) {
		fail(QStringLiteral("The attachment was not saved: %1")
		             .arg(node_path.isEmpty()   ? QStringLiteral("no place to stage it")
		                  : m_rpc->c.error[0] ? QString::fromUtf8(m_rpc->c.error)
		                                      : QString::fromUtf8(fzn_gui_rpc_silent(m_rpc))));
		return false;
	}
	if (!fzn_stage_out_done(where, staged)) {
		fail(QStringLiteral("The attachment was not saved: %1 could not be written.").arg(fzn_picked_shown(where)));
		return false;
	}
	tell(QStringLiteral("Saved %1 bytes to %2.").arg(size).arg(fzn_picked_shown(where)));
	return true;
}

int fzn_notebook_view::export_kind() const
{
	int counts[3] = { 0, 0, 0 }, i, best = FZN_RPC_FOLDER_MBOX;

	for (i = 0; i < m_list->count(); i++) {
		const int type = m_list->item(i)->data(ROLE_TYPE).toInt();

		if (type == FZN_NOTE_TYPE_MAIL)
			counts[FZN_RPC_FOLDER_MBOX]++;
		else if (type == FZN_NOTE_TYPE_PERSON)
			counts[FZN_RPC_FOLDER_VCF]++;
		else if (type == FZN_NOTE_TYPE_EVENT || type == FZN_NOTE_TYPE_TASK)
			counts[FZN_RPC_FOLDER_ICS]++;
	}
	for (i = 1; i < 3; i++)
		if (counts[i] > counts[best])
			best = i;
	return best;
}

/* THE NAME OF THE FOLDER OPEN, nothing for the top. */
QString fzn_notebook_view::folder_name() const { return m_location->text().section(QLatin1Char('/'), -1).trimmed(); }

bool fzn_notebook_view::export_files(const QString &dir) { return !shared() && export_files(dir, parent_id(), folder_name()); }

bool fzn_notebook_view::export_files(const QString &dir, const QString &folder, const QString &name)
{
	const bool top = folder == QLatin1String("top");
	const QByteArray id = top ? QByteArray(32, '\0') : QByteArray::fromHex(folder.toLatin1());

	if (dir.isEmpty() || id.size() != 32)
		return false;
	if (m_work->running()) {
		fail(QStringLiteral("Other work runs here; wait for it, or stop it."));
		return false;
	}
	/* A NOTE A STEP WHILE THE PERSON GOES ON, as the other exports (sec 1710). */
	struct out {
		fzn_notes_out_t *o = nullptr;
		fzn_notes_out_said_t said;
		QString before;
		~out() { fzn_notes_out_end(o); }
	};
	auto st = std::make_shared<out>();
	st->o = fzn_notes_out_begin(&m_rpc->c, reinterpret_cast<const uint8_t *>(id.constData()),
	                            QFile::encodeName(QFileInfo(dir).absoluteFilePath()).constData(),
	                            (top || name.isEmpty() ? tr("Notes") : name).toUtf8().constData(), &st->said);
	if (!st->o) {
		fail(tr("Nothing was exported: %1").arg(QString::fromUtf8(st->said.why)));
		return false;
	}
	st->before = m_status->text();
	m_stop->setText(tr("Stop exporting"));
	m_stop->show();
	const auto ended = [this, st](const QString &first) {
		QStringList lines{ first };

		m_stop->hide();
		set_status(st->before);
		if (st->said.left)
			lines << tr("Not written: %1").arg(QString::fromUtf8(st->said.names));
		for (const QString &line : lines)
			say(line);
		m_status->setText(lines.join(QLatin1Char('\n')));
		m_status->setVisible(true);
	};
	const auto came = [st]() {
		return tr("%n note(s)", nullptr, (int)st->said.notes) + QStringLiteral(", ")
		       + tr("%n attached file(s)", nullptr, (int)st->said.files) + QStringLiteral(", ")
		       + tr("%n other item(s)", nullptr, (int)st->said.others);
	};
	m_work->start(
	        [st, came, ended, this]() {
		        const int rc = fzn_notes_out_step(st->o, &st->said);

		        if (rc > 0) {
			        set_status(tr("Exporting: %1 so far...").arg(came()));
			        return (int)FZN_WORK_MORE;
		        }
		        ended(rc < 0 ? tr("The export stopped before its end: %1. In %2 so far: %3.")
		                               .arg(QString::fromUtf8(st->said.why), QString::fromUtf8(st->said.path), came())
		                     : tr("Exported to %1: %2.").arg(QString::fromUtf8(st->said.path), came()));
		        return (int)FZN_WORK_DONE;
	        },
	        [st, came, ended]() {
		        ended(tr("Stopped exporting. In %1 so far: %2.").arg(QString::fromUtf8(st->said.path), came()));
	        });
	return true;
}

bool fzn_notebook_view::export_folder(const QString &path, int format)
{
	return !shared() && export_folder(path, format, parent_id());
}

bool fzn_notebook_view::export_folder(const QString &path, int format, const QString &folder)
{
	static const char *const kinds[][2] = { { "mail", "mails" }, { "entry", "entries" }, { "item", "items" } };
	QByteArray id(32, '\0');
	QString where = path;

	if (path.isEmpty() || format < FZN_RPC_FOLDER_MBOX || format > FZN_RPC_FOLDER_ICS)
		return false;
	if (folder != QLatin1String("top"))
		id = QByteArray::fromHex(folder.toLatin1());
	if (id.size() != 32)
		return false;
	if (m_work->running()) {
		fail(QStringLiteral("Other work runs here; wait for it, or stop it."));
		return false;
	}
	/* THE NODE WRITES IT, as an attachment saved (sec 1643): a plain path
	 * made whole, a picked place staged and copied out. */
	if (!fzn_picked_uri(where))
		where = QFileInfo(where).absoluteFilePath();
	/* A PAGE A STEP (sec 1657) WHILE THE PERSON GOES ON (sec 1710): how
	 * many written said between pages, what it came to when it ends. */
	struct out {
		QByteArray id, at;
		QString where, before;
		std::unique_ptr<QTemporaryFile> staged;
		int format = 0;
		size_t from = 0, written = 0, left_out = 0;
		uint64_t bytes = 0;
	};
	auto st = std::make_shared<out>();
	st->id = id;
	st->where = where;
	st->format = format;
	st->before = m_status->text();
	st->staged.reset(new QTemporaryFile(fzn_staged_template("export")));
	const QString node_path = fzn_stage_out(where, *st->staged);
	if (node_path.isEmpty()) {
		fail(QStringLiteral("The folder was not exported: no place to stage it"));
		return false;
	}
	st->at = node_path.toUtf8();
	m_stop->setText(QStringLiteral("Stop exporting"));
	m_stop->show();
	m_work->start(
	        [this, st]() {
		        size_t w = 0, l = 0, next = 0;
		        uint64_t b = 0;

		        if (fzn_rpc_notes_folder_write_page(&m_rpc->c, reinterpret_cast<const uint8_t *>(st->id.constData()),
		                                            (enum fzn_rpc_folder_format)st->format, st->at.constData(), st->from,
		                                            &w, &l, &b, &next)
		            != FZN_RPC_OK) {
			        m_stop->hide();
			        set_status(st->before);
			        fail(QStringLiteral("The folder was not exported: %1")
			                     .arg(m_rpc->c.error[0] ? QString::fromUtf8(m_rpc->c.error)
			                                            : QString::fromUtf8(fzn_gui_rpc_silent(m_rpc))));
			        return (int)FZN_WORK_DONE;
		        }
		        st->written += w;
		        st->left_out += l;
		        st->bytes += b;
		        if (next) {
			        st->from = next;
			        set_status(QStringLiteral("Exporting: %1 written so far...").arg(st->written + st->left_out));
			        return (int)FZN_WORK_MORE;
		        }
		        m_stop->hide();
		        /* WHAT IT SAID BEFORE, put back: no list refreshed after an
		         * export says its own, and "Exporting..." would stand. */
		        set_status(st->before);
		        if (!fzn_stage_out_done(st->where, *st->staged)) {
			        fail(QStringLiteral("The folder was not exported: %1 could not be written.").arg(fzn_picked_shown(st->where)));
			        return (int)FZN_WORK_DONE;
		        }
		        say(QStringLiteral("Exported %1 %2, %3, to %4.")
		                    .arg(st->written)
		                    .arg(QString::fromLatin1(kinds[st->format][st->written == 1u ? 0 : 1]),
		                         fzn_size_words(st->bytes), qtkit_picked_name(st->where)));
		        /* NAMED, NOT HIDDEN: what did not go in, and why. */
		        if (st->left_out)
			        fail(QStringLiteral("%1 %2 not exported: %3")
			                     .arg(st->left_out)
			                     .arg(QString::fromLatin1(kinds[st->format][st->left_out == 1u ? 0 : 1]),
			                          st->format == FZN_RPC_FOLDER_MBOX ? QStringLiteral("attachments not on this host")
			                                                            : QStringLiteral("content not here yet")));
		        return (int)FZN_WORK_DONE;
	        },
	        [this, st]() {
		        m_stop->hide();
		        set_status(st->before);
		        QFile::remove(QString::fromUtf8(st->at));
		        say(QStringLiteral("Stopped exporting; nothing was kept."));
	        });
	return true;
}

bool fzn_notebook_view::mark_done(bool done)
{
	QString why;

	if (m_open.isEmpty() || m_item_type != FZN_NOTE_TYPE_TASK)
		return false;
	if (ask(QStringLiteral("set note %1 %2").arg(m_open, done ? QStringLiteral("done") : QStringLiteral("undone")),
	        &why)
	    != 1) {
		fail(QStringLiteral("The task was not marked: %1").arg(why));
		return false;
	}
	tell(done ? QStringLiteral("Marked done.") : QStringLiteral("Marked not done."));
	refresh();
	return true;
}

bool fzn_notebook_view::put_off_alarm(const QString &id, int seconds)
{
	QString why;

	if (id.size() != 64 || seconds < 0 || seconds > 99999999)
		return false;
	if (ask(seconds ? QStringLiteral("set note %1 snooze %2").arg(id).arg(seconds)
	                : QStringLiteral("set note %1 dismiss").arg(id),
	        &why)
	    != 1) {
		fail(QStringLiteral("The alarm was not put off: %1").arg(why));
		return false;
	}
	const QString line = seconds ? QStringLiteral("Alarm put off %1.").arg(fzn_count_words((seconds + 59) / 60, "minute", "minutes"))
	                             : QStringLiteral("Alarm dismissed.");
	say(line);
	set_status(line);
	return true;
}

void fzn_notebook_view::say(const QString &line)
{
	if (m_log)
		m_log(line);
}

/* WHAT THE PERSON'S ACT DID, sec 2195: logged, and said over the note, where a
 * poll leaves it standing -- a host's log is on another page, or on none. */
void fzn_notebook_view::tell(const QString &line)
{
	say(line);
	m_status->setText(line);
	m_status->setVisible(!line.isEmpty());
}

/* A REFUSAL OF WHAT THE PERSON JUST DID, sec 990: logged, and said where
 * they are looking. */
void fzn_notebook_view::fail(const QString &line)
{
	say(line);
	if (m_notice)
		m_notice(line);
	else
		set_status(line);
}

void fzn_notebook_view::set_status(const QString &text)
{
	m_status->setText(text);
	m_status->setVisible(!text.isEmpty());
	fzn_keep_answer::said(m_status);
}

/* THE NODE'S WORDS FOR A REFUSAL, or that it did not answer. */
static QString refused_words(const fzn_gui_rpc *r)
{
	/* NOT ANSWERED YET, sec 2027, in the words that say it may be done. */
	if (r->c.error_code == FZN_RPC_ERR_TIMEOUT)
		return QString::fromUtf8(fzn_gui_rpc_silent(r));
	return r->c.error[0] ? QString::fromUtf8(r->c.error) : QString::fromUtf8(fzn_gui_rpc_silent(r));
}

int fzn_notebook_view::note_add(uint16_t type, const QString &title, QString *id_or_why)
{
	const QByteArray t = title.toUtf8();
	const QByteArray parent = QByteArray::fromHex(parent_id().toLatin1());
	const QByteArray ask = parent.toHex() + ' ' + QByteArray::number(type) + ' ' + t;
	uint8_t id[32];

	/* THE SAME NOTE ASKED AGAIN after no answer, under the id it was asked
	 * by, sec 2027: the node answers the note it made, and makes none. */
	const uint8_t *asked = m_unanswered.id_for(&m_rpc->c, ask);
	if (!asked) {
		m_answered = false;
		*id_or_why = refused_words(m_rpc);
		return 0;
	}
	const int rc = fzn_rpc_note_add_asked(
	        &m_rpc->c, parent.size() == 32 ? reinterpret_cast<const uint8_t *>(parent.constData()) : nullptr, type,
	        t.constData(), (size_t)t.size(), asked, id);
	m_unanswered.after(rc);
	if (rc != FZN_RPC_OK) {
		m_answered = m_rpc->c.answered;
		*id_or_why = refused_words(m_rpc);
		return 0;
	}
	m_answered = true;
	*id_or_why = QString::fromLatin1(QByteArray(reinterpret_cast<const char *>(id), 32).toHex());
	return 1;
}

int fzn_notebook_view::note_set(const QString &id, int field, const QByteArray &value, QString *why,
                                const fzn_rpc_note_at *at)
{
	const QByteArray idb = QByteArray::fromHex(id.toLatin1());

	if (idb.size() != 32
	    || fzn_rpc_note_set_at(&m_rpc->c, reinterpret_cast<const uint8_t *>(idb.constData()), at, field,
	                           reinterpret_cast<const uint8_t *>(value.constData()), (size_t)value.size())
	               != FZN_RPC_OK) {
		m_answered = m_rpc->c.answered;
		*why = idb.size() != 32 ? QStringLiteral("no such note") : refused_words(m_rpc);
		return 0;
	}
	m_answered = true;
	return 1;
}

int fzn_notebook_view::note_text(const QByteArray &text, QString *why, const fzn_rpc_note_at *at)
{
	const QByteArray idb = QByteArray::fromHex(m_open.toLatin1());

	if (idb.size() != 32
	    || fzn_rpc_note_set_text_at(&m_rpc->c, reinterpret_cast<const uint8_t *>(idb.constData()), at,
	                                text.constData(), (size_t)text.size())
	               != FZN_RPC_OK) {
		m_answered = m_rpc->c.answered;
		*why = idb.size() != 32 ? QStringLiteral("no such note") : refused_words(m_rpc);
		return 0;
	}
	m_answered = true;
	return 1;
}

int fzn_notebook_view::note_share(const QString &to, int add, int catch_up, QString *why)
{
	const QByteArray idb = QByteArray::fromHex(m_open.toLatin1());
	const QByteArray name = to.toUtf8();

	if (idb.size() != 32
	    || fzn_rpc_note_share(&m_rpc->c, reinterpret_cast<const uint8_t *>(idb.constData()), name.constData(),
	                          (size_t)name.size(), add, catch_up)
	               != FZN_RPC_OK) {
		m_answered = m_rpc->c.answered;
		*why = idb.size() != 32 ? QStringLiteral("no such note") : refused_words(m_rpc);
		return 0;
	}
	m_answered = true;
	return 1;
}

int fzn_notebook_view::note_item(int what, int index, const QString &text, QString *why)
{
	const QByteArray idb = QByteArray::fromHex(m_open.toLatin1());
	const QByteArray t = text.toUtf8();
	/* WHOSE LIST IT IS goes with it, sec 2440: another's may have its id. */
	const QByteArray whose = shared() ? QByteArray::fromHex(m_sharer_keys.value(m_tree, m_tree).toLatin1()) : QByteArray();

	if (idb.size() != 32
	    || fzn_rpc_note_item_of(&m_rpc->c, whose.size() == 32 ? reinterpret_cast<const uint8_t *>(whose.constData()) : nullptr,
	                            reinterpret_cast<const uint8_t *>(idb.constData()), what, (unsigned)index, t.constData(),
	                            (size_t)t.size())
	               != FZN_RPC_OK) {
		m_answered = m_rpc->c.answered;
		*why = idb.size() != 32 ? QStringLiteral("no such note") : refused_words(m_rpc);
		return 0;
	}
	m_answered = true;
	return 1;
}

QString fzn_notebook_view::parent_id() const
{
	return m_path.isEmpty() ? QStringLiteral("top") : m_path.last();
}

/* ---- reading ------------------------------------------------------------- */

void fzn_notebook_view::refresh()
{
	uint64_t stamp = 0;
	QString key = QStringLiteral("%1\n%2\n%3%4")
	                      .arg(m_tree, m_path.join(QLatin1Char(',')))
	                      .arg(m_trash ? 1 : 0)
	                      .arg(m_archived ? 1 : 0);

	/* THE LISTS ONLY WHEN SOMETHING MOVED, sec 1006: a folder of 100000
	 * notes is some 9000 requests, and a host refreshes every two seconds.
	 * Asked before reading, so a write while it reads moves it again; a
	 * node without the verb, or keeping no stamp, answers nothing to go by
	 * and the lists are read every time, as before. */
	/* THROUGH THE TYPED CLIENT, sec 1199: in binary on a host's socket. */
	{
		const int rc = fzn_rpc_notes_stamp(&m_rpc->c, &stamp);

		m_answered = rc == FZN_RPC_OK || m_rpc->c.answered;
		if (rc != FZN_RPC_OK)
			stamp = 0;
	}
	if (!stamp || stamp != m_shown_stamp || key != m_shown_key) {
		refresh_trees();
		refresh_list();
		m_shown_stamp = stamp;
		m_shown_key = key;
	}
	refresh_note();
	refresh_shares();
}

void fzn_notebook_view::refresh_trees()
{
	QString detail;
	int at = 0, i;

	m_updating = true;
	m_trees->clear();
	m_sharer_keys.clear();
	m_trees->addItem(QStringLiteral("My notes"), QString());
	/* `ok COUNT NAME,HOST,PORT ...`: a contact whose share this node took. */
	if (ask(QStringLiteral("list received"), &detail) == 1) {
		QStringList words = detail.split(QLatin1Char(' '), Qt::SkipEmptyParts);

		for (i = 1; i < words.size(); i++) {
			QString name = words[i].section(QLatin1Char(','), 0, 0);

			m_trees->addItem(QStringLiteral("Shared by %1").arg(name), name);
		}
	}
	/* AND EVERY USER WHOSE TREE IS HELD, sec 988: `list sharer` pages of
	 * `KEY,KIND,NAME`. A member who shared with a group and is no contact
	 * here -- a group's notebook -- was in no list above, so it could not
	 * be opened at all. Opened by key, which `list shared` takes. A contact
	 * already named above is not offered twice. */
	{
		size_t from = 0, total = 0, guard;

		/* EVERY PAGE, sec 1006: 64 stopped at 704 sharers, unsaid. Each page
		 * brings one at least, so the total bounds the pages. */
		for (guard = 0; guard <= total + 1u; guard++) {
			QStringList words;

			if (ask(QStringLiteral("list sharer %1").arg(from), &detail) != 1)
				break;
			words = detail.split(QLatin1Char(' '), Qt::SkipEmptyParts);
			if (words.size() < 2)
				break;
			total = words[0].toULongLong();
			for (i = 2; i < words.size(); i++) {
				QString key = words[i].section(QLatin1Char(','), 0, 0);
				QString kind = words[i].section(QLatin1Char(','), 1, 1);
				QString name = unescape(words[i].section(QLatin1Char(','), 2));

				from++;
				/* THE KEY BEHIND EACH CHOICE, sec 1194: a contact's tree is
				 * chosen by name and asked by this key. */
				m_sharer_keys.insert(kind == QStringLiteral("contact") ? name : key, key);
				if (kind == QStringLiteral("contact")) {
					if (m_trees->findData(name) < 0)
						m_trees->addItem(QStringLiteral("Shared by %1").arg(name), name);
				} else if (kind == QStringLiteral("group")) {
					m_trees->addItem(
					        QStringLiteral("Shared in %1 by %2").arg(name, key.left(8)), key);
				} else {
					m_trees->addItem(
					        QStringLiteral("Shared by a removed contact, %1").arg(key.left(8)),
					        key);
				}
			}
			if (from >= total || words.size() == 2)
				break;
		}
	}
	/* THE LIST SAYS IT HOLDS MORE: one given notes and with none of their
	 * own met "My notes" and "Nothing here yet.", the shared ones behind a
	 * closed list that did not say it had anything else in it
	 * (fuzzypickles' group week). */
	if (m_trees->count() > 1)
		m_trees->setItemText(0, tr("My notes (and %n shared with you)", nullptr, m_trees->count() - 1));
	for (i = 0; i < m_trees->count(); i++)
		if (m_trees->itemData(i).toString() == m_tree)
			at = i;
	m_trees->setCurrentIndex(at);
	m_updating = false;
}

void fzn_notebook_view::refresh_list()
{
	QScrollBar *bar = m_list->verticalScrollBar();
	int keep = bar ? bar->value() : 0;
	static fzn_rpc_notes_list_resp_t notes;
	uint8_t parent[32] = { 0 }, sharer[32] = { 0 };
	int pinned_at = 0;
	size_t i;
	bool readable = true;

	/* THE ANSWER TO AN ACT -- Saved. -- kept over a host's poll (sec 1225). */
	fzn_keep_answer answer(m_status);

	m_updating = true;
	m_list->clear();
	/* THROUGH THE TYPED CLIENT, sec 1194: one request where the node reads
	 * binary, every page of the verbs where it does not -- no cap of its
	 * own either way (sec 1006). A shared tree is asked by its sharer's
	 * key: a group member's is the key itself, a contact's the one `list
	 * sharer` gave for the name, and a tree no key is known for is not
	 * held here, so it lists nothing. */
	if (!m_path.isEmpty())
		readable = QByteArray::fromHex(m_path.last().toLatin1()).size() == 32;
	if (readable && !m_path.isEmpty())
		memcpy(parent, QByteArray::fromHex(m_path.last().toLatin1()).constData(), 32);
	if (readable && shared()) {
		QByteArray key = QByteArray::fromHex(m_sharer_keys.value(m_tree, m_tree).toLatin1());

		readable = key.size() == 32;
		if (readable)
			memcpy(sharer, key.constData(), 32);
	}
	notes.count = 0;
	if (readable) {
		const int rc = fzn_rpc_notes_list(&m_rpc->c, parent, shared() ? sharer : nullptr, 0, &notes);

		m_answered = rc == FZN_RPC_OK || m_rpc->c.answered;
		if (rc != FZN_RPC_OK)
			notes.count = 0;
	}
	/* A NOTE OF MORE THAN ONE VERSION is one changed on two devices at once,
	 * sec 1987: each row a version, which the node names and counts across
	 * every folder (sec 2011), so one of two moved apart, the only one in
	 * this folder, is still said and opened as a version. A node that says
	 * neither is counted here, by the rows in this folder, as before. */
	QHash<QByteArray, int> rows_of, row_at, versions_of;

	for (i = 0; i < notes.count; i++) {
		const QByteArray key(reinterpret_cast<const char *>(notes.entries[i].id), 32);

		rows_of[key]++;
		if (notes.entries[i].versions > 0)
			versions_of[key] = notes.entries[i].versions;
	}
	for (i = 0; i < notes.count; i++) {
		const fzn_rpc_notes_list_entry_t *e = &notes.entries[i];
		const int type = e->content_type;
		const QByteArray key(reinterpret_cast<const char *>(e->id), 32);
		const int versions = e->versions > 0 ? e->versions : rows_of.value(key);
		const int row = versions < 2 ? -1 : e->versions > 0 ? e->version : row_at[key]++;
		const bool trashed = (e->flags & FZN_NOTE_FLAG_TRASHED) != 0u;
		const bool archived = (e->flags & FZN_NOTE_FLAG_ARCHIVED) != 0u;
		const bool pinned = (e->flags & FZN_NOTE_FLAG_PINNED) != 0u;

		/* THE TRASH, THE ARCHIVE, or everything but: one list, three
		 * views. A trashed note is in the trash whether or not it was
		 * archived first. */
		if (trashed != m_trash || (!m_trash && archived != m_archived))
			continue;
		QString title = QString::fromUtf8(e->title, (int)e->title_len);
		/* NOT HERE YET, sec 514: the note's blob, or its wrap key, has
		 * not arrived, so it has no title to show -- said, rather than
		 * shown as a row with nothing in it. */
		QString shown = e->pending                     ? QStringLiteral("(not here yet)")
		                : type == FZN_NOTE_TYPE_FOLDER ? fzn_own_way(title) + QStringLiteral("/")
		                                                : fzn_own_way(title);
		/* THE LABELS IN THE ROW, sec 983, after the title, and on hover;
		 * a listing keeps FZN_RPC_NOTES_LABELS_SHOWN of them, and more
		 * past it is said. */
		QString labels = QString::fromUtf8(e->labels, (int)e->labels_len)
		                         .split(QLatin1Char('\0'), Qt::SkipEmptyParts)
		                         .join(QStringLiteral(", "));
		if (e->labels_cut && !labels.isEmpty())
			labels += QStringLiteral("...");
		if (!e->pending && !labels.isEmpty())
			shown += QStringLiteral("  [%1]").arg(fzn_own_way(labels));
		/* WHERE IT STANDS, sec 987: a note moved apart on two devices
		 * is under two folders at once, and one whose folder this
		 * host does not hold is shown at the top -- each said, where
		 * before it looked like any other row. A shared tree's top is
		 * every root the sharer sent, none reachable, so not there. */
		if (e->contested && row >= 0 && rows_of.value(key) < versions)
			shown += tr(" (changed on two devices; %n other version(s) in another folder)", nullptr,
			            versions - rows_of.value(key));
		else if (e->contested && row >= 0)
			shown += tr(" (changed on two devices)");
		else if (e->contested)
			shown += QStringLiteral(" (in two folders)");
		else if (!e->reachable && !shared() && m_path.isEmpty())
			shown += QStringLiteral(" (its folder is not here)");
		auto *item = new QListWidgetItem(pinned ? QStringLiteral("* ") + shown : shown);

		item->setData(ROLE_ID,
		              QString::fromLatin1(QByteArray(reinterpret_cast<const char *>(e->id), 32).toHex()));
		item->setData(ROLE_TYPE, type);
		item->setData(ROLE_TITLE, title);
		item->setData(ROLE_ROW, row);
		if (!labels.isEmpty())
			item->setToolTip(fzn_plain_tip(labels));
		/* PINNED FIRST, in the order they came; the rest after. */
		if (pinned)
			m_list->insertItem(pinned_at++, item);
		else
			m_list->addItem(item);
		if (item->data(ROLE_ID).toString() == m_open && (m_open_row < 0 || row == m_open_row))
			m_list->setCurrentItem(item);
	}
	/* A VERSION NO LONGER BESIDE ANOTHER, sec 1987: settled, here or on
	 * another device, so the note is opened as it stands. */
	{
		const QByteArray open = QByteArray::fromHex(m_open.toLatin1());

		m_open_versions = versions_of.value(open, rows_of.value(open));
		if (m_open_row >= 0 && m_open_versions < 2)
			m_open_row = -1;
	}
	/* THE READER'S PLACE, put back after the selection above scrolled to
	 * the open note. */
	if (bar)
		bar->setValue(keep);
	m_updating = false;
	if (!m_answered)
		set_status(QStringLiteral("The node did not answer; what is shown may be out of "
		                          "date."));
	else if (m_list->count() == 0 && !m_trash && !m_archived && !shared() && m_path.isEmpty()
	         && m_trees->count() > 1)
		/* NONE OF ONE'S OWN, AND SOME SHARED: where they are, said. */
		set_status(tr("No notes of your own yet. Notes shared with you are in the list above, "
		              "from %n sharer(s).",
		              nullptr, m_trees->count() - 1));
	else if (m_list->count() == 0)
		set_status(m_trash      ? QStringLiteral("The trash is empty.")
		           : m_archived ? QStringLiteral("Nothing is archived here.")
		                        : QStringLiteral("Nothing here yet."));
	else {
		set_status(QString());
		answer.restore();
		m_status->setVisible(!m_status->text().isEmpty());
	}
	m_location->setText(m_path_titles.isEmpty() ? QStringLiteral("/")
	                                            : m_path_titles.join(QStringLiteral(" / ")));
	m_location->setAccessibleName(tr("Folder: %1").arg(m_location->text()));
	m_up->setEnabled(!m_path.isEmpty());
}

QStringList fzn_notebook_view::items_of(const QString &get, QList<bool> *ticks, int *waiting)
{
	QStringList lines;
	QString detail;
	size_t from = 0, total = 0, guard;

	/* `TOTAL FROM FLAGS,TEXT ...`, every page. */
	for (guard = 0; guard < 256u; guard++) {
		QStringList w;
		int i;

		if (ask(QStringLiteral("%1 items %2").arg(get).arg(from), &detail) != 1)
			break;
		w = detail.split(QLatin1Char(' '), Qt::SkipEmptyParts);
		total = w.value(0).toULongLong();
		for (i = 2; i < w.size(); i++) {
			const unsigned flags = w[i].section(QLatin1Char(','), 0, 0).toUInt();
			const bool ticked = (flags & FZN_NOTE_ITEM_FLAG_CHECKED) != 0u;

			if (waiting)
				*waiting += (flags & FZN_NODE_NOTES_ITEM_WAITING) != 0u;
			if (ticks)
				*ticks << ticked;
			lines << (ticked ? QStringLiteral("[x] ") : QStringLiteral("[ ] "))
			                 + unescape(w[i].section(QLatin1Char(','), 1));
			from++;
		}
		if (from >= total || w.size() <= 2)
			break;
	}
	return lines;
}

void fzn_notebook_view::refresh_note()
{
	QString detail;
	/* ONE OF TWO VERSIONS, sec 1987, is read, not edited: kept first. */
	bool editing = !shared() && m_open_row < 0;
	bool have = !m_open.isEmpty();
	bool pending = false;
	/* AN EDIT NOT YET SAVED SURVIVES A REFRESH, sec 1003, as the list keeps
	 * the reader's place: a host refreshing on a timer otherwise threw away
	 * what was typed between two keys. Taken here, put back below. */
	bool same = have && editing && m_read_note == m_open;
	bool keep_title = same && !m_title->isReadOnly() && m_title->text() != m_title_read;
	bool keep_labels = same && !m_labels->isReadOnly() && m_labels->text() != m_labels_read;
	bool keep_body = same && !m_body->isReadOnly() && m_body->toPlainText() != m_body_read;
	QString title_was = m_title_read, labels_was = m_labels_read, body_was = m_body_read;
	/* AND SO DOES WHAT IS TYPED FOR A NOTE NOT YET MADE, sec 1757. */
	const bool still_drafting = m_drafting && !have && editing;

	keep_draft();
	if (still_drafting)
		keep_title = keep_body = true;

	/* A VERSION BEING READ STAYS ON SCREEN across a refresh, as the list
	 * keeps the reader's place. */
	refresh_history();
	if (m_viewing >= 0 && show_version(m_viewing))
		return;
	m_viewing = -1;
	m_restore_version->setEnabled(false);

	/* THE NOTE AS READ, by one binary request or by the verbs -- read before
	 * anything shown is cleared, so a read the node did not answer leaves
	 * the note as it stands (sec 2029). */
	QString get;
	struct {
		int type = 0;
		unsigned flags = 0;
		bool pending = false, reachable = true, contested = false, body_known = false;
		bool items_known = false;
		QString title, labels, ref, body, body_why;
		QByteArray photo, version;
		QStringList items;
		QList<bool> ticks;
		int waiting = 0;
	} r;
	bool read = false, unanswered = false;

	if (have) {
		get = shared()          ? QStringLiteral("get shared %1 %2").arg(m_tree, m_open)
		      : m_open_row >= 0 ? QStringLiteral("get note %1 row %2").arg(m_open).arg(m_open_row)
		                        : QStringLiteral("get note %1").arg(m_open);
		/* ONE REQUEST, sec 1201: the fields, meta, an attachment's reference
		 * and the text, where they were three or four asks and a file
		 * written and read back every refresh. A node reading no binary is
		 * asked the verbs as before. */
		static fzn_rpc_note_open_t opened;
		const QByteArray idb = QByteArray::fromHex(m_open.toLatin1());
		const QByteArray key = QByteArray::fromHex(m_sharer_keys.value(m_tree, m_tree).toLatin1());
		int rc = FZN_RPC_ERR_UNKNOWN_MSG_TYPE;

		/* A VERSION BY ITS ROW is asked by the verbs, which name it. */
		if (idb.size() == 32 && (!shared() || key.size() == 32) && m_open_row < 0)
			rc = fzn_rpc_note_open(&m_rpc->c,
			                       shared() ? reinterpret_cast<const uint8_t *>(key.constData()) : nullptr,
			                       reinterpret_cast<const uint8_t *>(idb.constData()), &opened);
		if (rc == FZN_RPC_OK) {
			read = true;
			m_answered = true;
			r.type = opened.content_type;
			r.flags = opened.flags;
			r.pending = opened.pending;
			r.reachable = opened.reachable;
			r.contested = opened.contested;
			if (opened.has_version)
				r.version = QByteArray(reinterpret_cast<const char *>(opened.version), 16);
			r.title = QString::fromUtf8(opened.title, (int)opened.title_len);
			r.labels = QString::fromUtf8(opened.labels, (int)opened.labels_len);
			r.ref = QString::fromLatin1(
			        QByteArray(reinterpret_cast<const char *>(opened.ref), (int)opened.ref_len).toHex());
			if (!r.pending && r.type != FZN_NOTE_TYPE_FOLDER && r.type != FZN_NOTE_TYPE_ATTACHMENT
			    && r.type != FZN_NOTE_TYPE_LIST) {
				/* AN ENTRY's TEXT IS ITS FIELDS, shown as lines (sec 1624). */
				r.body = body_shown(r.type, QByteArray(opened.text ? opened.text : "", (int)opened.text_len));
				r.body_known = true;
				if (r.type == FZN_NOTE_TYPE_PERSON)
					r.photo = person_photo(QByteArray(opened.text ? opened.text : "", (int)opened.text_len));
			}
			/* A CHECKLIST'S TEXT IS ITS ITEMS (sec 442), so they came with
			 * it, sec 1202: read here rather than asked again a page at a
			 * time. Items that do not parse to the end are not shown as
			 * the whole list; the verbs are asked instead. */
			if (!r.pending && r.type == FZN_NOTE_TYPE_LIST) {
				fzn_note_t list;
				fzn_note_item_t item;
				size_t cursor = 0;
				fzn_note_err_t e;

				memset(&list, 0, sizeof(list));
				list.text = reinterpret_cast<const uint8_t *>(opened.text);
				list.text_len = opened.text ? opened.text_len : 0u;
				while ((e = fzn_note_item_next(&list, &cursor, &item)) == FZN_NOTE_OK) {
					const bool ticked = (item.flags & FZN_NOTE_ITEM_FLAG_CHECKED) != 0u;

					r.ticks << ticked;
					r.waiting += (item.flags & FZN_NODE_NOTES_ITEM_WAITING) != 0u;
					r.items << (ticked ? QStringLiteral("[x] ") : QStringLiteral("[ ] "))
					                   + QString::fromUtf8(reinterpret_cast<const char *>(item.text),
					                                       (int)item.text_len);
				}
				r.items_known = e == FZN_NOTE_ERR_SHORT;
			}
		} else if (rc == FZN_RPC_ERR_UNKNOWN_MSG_TYPE && ask(get, &detail) == 1) {
			/* `TYPE FLAGS CREATED EDITED PARENT blob|pending LEN REACHABLE
			 * CONTESTED TITLE`, the two flags since sec 828. */
			QStringList f = detail.split(QLatin1Char(' '));

			read = true;
			r.type = f.value(0).toInt();
			r.flags = f.value(1).toUInt();
			r.title = unescape(f.mid(9).join(QLatin1Char(' ')));
			r.pending = f.value(5) == QStringLiteral("pending");
			r.reachable = f.value(7) != QStringLiteral("0");
			r.contested = f.value(8) == QStringLiteral("1");
			/* THE VERSION READ, sec 2011, for a save to say it saw: a node
			 * from before it refuses the word, and nothing is said. */
			if (editing) {
				QString v;

				if (ask(QStringLiteral("%1 version").arg(get), &v) == 1
				    && QByteArray::fromHex(v.trimmed().toLatin1()).size() == 16)
					r.version = QByteArray::fromHex(v.trimmed().toLatin1());
			}
			/* THE LABELS, sec 983: `ok COLOUR LABELS`, a NUL between two. */
			if (!r.pending && r.type != FZN_NOTE_TYPE_FOLDER) {
				QString meta;

				if (ask(QStringLiteral("%1 meta").arg(get), &meta) == 1)
					r.labels = unescape(meta.section(QLatin1Char(' '), 1));
			}
			if (!r.pending && r.type == FZN_NOTE_TYPE_ATTACHMENT) {
				QString ref;

				if (ask(QStringLiteral("%1 ref").arg(get), &ref) == 1)
					r.ref = ref.trimmed();
			} else if (!r.pending && r.type != FZN_NOTE_TYPE_FOLDER && r.type != FZN_NOTE_TYPE_LIST) {
				QTemporaryFile file;

				if (file.open()) {
					QString path = file.fileName(), why;

					file.close();
					if (ask(QStringLiteral("%1 file %2").arg(get, path), &why) == 1) {
						QFile in(path);

						if (in.open(QIODevice::ReadOnly)) {
							const QByteArray all = in.readAll();

							r.body = body_shown(r.type, all);
							if (r.type == FZN_NOTE_TYPE_PERSON)
								r.photo = person_photo(all);
						}
						r.body_known = true;
					} else {
						r.body_why = why;
					}
				}
			}
		}
		/* UNANSWERED, not refused: the node said nothing of the note. */
		unanswered = !read && (rc == FZN_RPC_ERR_UNKNOWN_MSG_TYPE ? !m_answered : !m_rpc->c.answered);
	}

	/* ONE UNANSWERED READ CLOSED THE NOTE, sec 2029, and the words typed
	 * in it went with it -- a poll at a moment the node was slow. The note
	 * read before stays, as it was shown, an edit of it kept; said. A note
	 * asked for afresh is not shown yet, and is not opened. */
	if (have && unanswered && m_read_note == m_open) {
		set_status(tr("This note could not be read just now: the node did not answer. It is "
		              "shown as last read, and what you typed is kept."));
		return;
	}
	/* A CHECKLIST SHOWN, sec 2029: rewritten at each poll, its cursor went
	 * to the first line, so Tick and Remove hit the first item. Its text
	 * stays until it is read to differ, and the cursor stays on its item. */
	const bool list_shown = have && m_read_note == m_open && m_is_list;
	const QTextCursor list_at = m_body->textCursor();
	const int at_line = list_at.blockNumber(), at_column = list_at.positionInBlock();
	const QString at_item = list_at.block().text().mid(4);

	if (!keep_title)
		m_title->clear();
	m_title_read.clear();
	m_ref.clear();
	if (!keep_labels)
		m_labels->clear();
	m_labels_read.clear();
	if (!keep_body && !list_shown)
		m_body->clear();
	m_body_read.clear();
	m_is_list = false;
	m_is_mail = false;
	m_ticks.clear();
	m_flags = 0;
	m_photo->hide();
	if (have) {
		if (read) {
			const int type = r.type;
			QImage photo;

			/* THE PHOTO, sec 1701: at most 96 pixels a side, its shape kept.
			 * Somebody may have shared it: read as a picture in a line is. */
			if (type == FZN_NOTE_TYPE_PERSON && !r.photo.isEmpty())
				photo = fzn_picture_decode(r.photo, QSize(96, 96));
			if (!photo.isNull()) {
				m_photo->setPixmap(QPixmap::fromImage(photo));
				m_photo->setAccessibleName(QStringLiteral("Photo of %1").arg(r.title));
				m_photo->show();
			}

			m_flags = r.flags;
			/* THE VERSION AN EDIT IS OVER, sec 2011: the one read, unless an
			 * edit kept below began over an earlier one. */
			if (!keep_title && !keep_labels && !keep_body)
				m_seen = r.version;
			m_title_read = r.title;
			if (!keep_title)
				m_title->setText(m_title_read);
			m_open_type = type;
			m_is_list = type == FZN_NOTE_TYPE_LIST;
			if (list_shown && !m_is_list)
				m_body->clear();
			m_is_mail = type == FZN_NOTE_TYPE_MAIL;
			m_item_type = type == FZN_NOTE_TYPE_PERSON || type == FZN_NOTE_TYPE_EVENT || type == FZN_NOTE_TYPE_TASK
			                      ? type
			                      : 0;
			/* NOT HERE YET, sec 514: there is no content to show, and an
			 * edit of it the node would refuse. It can still be moved,
			 * pinned or trashed. */
			pending = r.pending;
			if (!pending && type != FZN_NOTE_TYPE_FOLDER) {
				m_labels_read = labels_shown(r.labels);
				if (!keep_labels)
					m_labels->setText(m_labels_read);
			}
			/* WHERE IT STANDS, sec 828, said, sec 987; two versions, sec 1987. */
			if (r.contested && m_open_row >= 0)
				set_status(tr("This note was changed on two devices at once, and each version "
				              "is listed. Keep this one to go on with it; the other goes to "
				              "its history."));
			else if (r.contested && rows_of(m_open) > 1)
				/* OPEN WHILE THE OTHER VERSION CAME, sec 2195: no row says
				 * which of them this is. */
				set_status(tr("This note was changed on two devices at once, and each version "
				              "is listed. Press the one to go on with."));
			else if (r.contested)
				set_status(QStringLiteral("This note was moved to two folders on two devices, "
				                          "and is shown in both."));
			else if (!r.reachable && !shared())
				set_status(QStringLiteral("This note's folder is not here yet, so it is shown "
				                          "at the top."));
			if (pending) {
				set_status(QStringLiteral("This note's content is not here yet; it can be "
				                          "moved, pinned or trashed, not edited."));
			} else if (type == FZN_NOTE_TYPE_ATTACHMENT) {
				/* A FILE, sec 1001: its reference, and where the file
				 * stands here, through the typed client -- in binary on
				 * a host's socket, sec 1203. */
				fzn_rpc_blob_status_resp_t st;
				const QByteArray root = QByteArray::fromHex(r.ref.left(64).toLatin1());

				m_ref = r.ref;
				if (root.size() == 32
				    && fzn_rpc_blob_status(&m_rpc->c, reinterpret_cast<const uint8_t *>(root.constData()), &st)
				               == FZN_RPC_OK
				    && st.known) {
					set_status(st.complete ? QStringLiteral("A file of %1 bytes, here.").arg(st.byte_len)
					                       : QStringLiteral("A file of %1 bytes, %2 of %3 parts here.")
					                                 .arg(st.byte_len)
					                                 .arg(st.leaves_held)
					                                 .arg(st.leaf_count));
				} else if (!m_ref.isEmpty()) {
					set_status(QStringLiteral("A file, not here: fetch it to open it."));
				}
			} else if (m_is_list) {
				if (r.items_known)
					m_ticks = r.ticks;
				const QStringList items = r.items_known ? r.items : items_of(get, &m_ticks, &r.waiting);
				const QString text = items.join(QLatin1Char('\n'));

				if (m_body->toPlainText() != text) {
					m_body->setPlainText(text);
					if (list_shown)
						keep_item_at(items, at_item, at_line, at_column);
				}
				m_body_read = text;
				if (shared())
					say_of_asked(items, r.waiting);
			} else if (type != FZN_NOTE_TYPE_FOLDER) {
				if (r.body_known) {
					m_body_read = r.body;
					if (!keep_body)
						m_body->setPlainText(m_body_read);
				} else if (!r.body_why.isEmpty()) {
					set_status(QStringLiteral("The text is not here yet: %1").arg(r.body_why));
				}
			}
			m_body->setEnabled(type != FZN_NOTE_TYPE_FOLDER && type != FZN_NOTE_TYPE_ATTACHMENT);
		} else {
			/* GONE, or refused: the node answered and gave no note. */
			if (unanswered)
				set_status(tr("The note could not be read just now: the node did not answer."));
			if (list_shown)
				m_body->clear();
			m_open.clear();
			have = false;
		}
	}
	if (!have)
		m_seen.clear();
	/* KEPT ONLY WHERE IT CAN STILL BE SAVED: gone, not here yet, or now a
	 * list, the node's copy is shown after all. */
	if (still_drafting) {
		keep_title = keep_body = false;
	} else if (!have || pending || m_is_list) {
		if (keep_title)
			m_title->setText(m_title_read);
		if (keep_labels)
			m_labels->setText(m_labels_read);
		if (keep_body)
			m_body->setPlainText(m_body_read);
		keep_title = keep_labels = keep_body = false;
	}
	m_drafting = !have && editing;
	if (m_drafting && !still_drafting) {
		m_title->setText(m_draft_title);
		m_body->setPlainText(m_draft_body);
	}
	if (m_drafting)
		m_body->setEnabled(true);
	const QString read_before = m_read_note;
	m_read_note = have ? m_open : QString();
	/* CHANGED UNDERNEATH AN EDIT: said, neither side winning in silence. A
	 * save says the version it began over (sec 2011), so another device's
	 * change is kept beside it, both listed, one to keep. */
	if ((keep_title && m_title_read != title_was) || (keep_labels && m_labels_read != labels_was)
	    || (keep_body && m_body_read != body_was))
		set_status(m_seen.isEmpty()
		                   ? tr("This note was changed elsewhere while you were editing it. Your edit "
		                        "is kept, not yet saved: saving it replaces that change.")
		                   : tr("This note was changed elsewhere while you were editing it. Your edit "
		                        "is kept, not yet saved: saving it keeps a change from another device "
		                        "beside yours, both listed, for you to keep one."));
	m_title->setReadOnly(!editing || pending);
	m_labels->setReadOnly(!editing || pending || !have);
	m_body->setReadOnly(!editing || m_is_list || m_is_mail || pending);
	/* AN EDIT LEFT UNSAVED COMES BACK the first time the note is read whole. */
	if (!have) {
		m_edits_of.clear();
		(void)m_edits->open(QString());
	} else if (m_edits_of != m_open && !m_title->isReadOnly() && !pending) {
		m_edits_of = m_open;
		edit_back(m_edits->open(QStringLiteral("note/") + m_open));
	}
	m_keep_version->setVisible(have && m_open_row >= 0);
	show_parts(have && m_is_mail && !pending && !shared());
	show_under(have && m_open_type != FZN_NOTE_TYPE_FOLDER && m_open_type != FZN_NOTE_TYPE_ATTACHMENT);
	/* A MAIL SHOWN IS READ, sec 1697, however it was opened -- the mail
	 * view, a search, a folder -- and once, as it comes into view: a
	 * refresh of the mail shown asks nothing. Not a contact's shared mail,
	 * whose read state is not this user's to keep. A node keeping none
	 * answers an error, which changes nothing shown. */
	if (have && m_is_mail && !pending && !shared() && m_open != read_before) {
		const QByteArray idb = QByteArray::fromHex(m_open.toLatin1());

		if (idb.size() == 32)
			(void)fzn_rpc_mail_read_set(&m_rpc->c, reinterpret_cast<const uint8_t *>(idb.constData()), 1, nullptr);
	}
	/* THE ROWS AS EDITABLE AS THE LINES, rebuilt to say so. */
	if (m_item_type && !m_lines_shown && rows_stale())
		rows_from_lines();
	show_item_form();
	m_new_list->setEnabled(editing);
	/* A LIST ANOTHER SHARES is ticked and added to as well (sec 2195), and its
	 * items are not changed or taken out. */
	const bool asking = have && shared() && m_is_list && !pending;

	m_item_text->setEnabled((editing && m_is_list && !pending) || asking);
	m_add_item->setEnabled(m_item_text->isEnabled());
	m_toggle->setEnabled(m_item_text->isEnabled());
	m_remove_item->setVisible(!asking);
	m_change_item->setVisible(!asking);
	m_remove_item->setEnabled(editing && m_is_list && !pending);
	m_change_item->setEnabled(editing && m_is_list && !pending);
	if (m_changing >= 0 && !(have && m_is_list && m_open == read_before))
		change_item_started(-1);
	m_cut_button->setEnabled(editing && have && !m_trash);
	m_move_here->setEnabled(editing && !m_trash && !m_cut.isEmpty());
	m_new_note->setEnabled(editing);
	m_new_folder->setEnabled(editing);
	m_new_person->setEnabled(editing);
	m_new_event->setEnabled(editing);
	m_new_task->setEnabled(editing);
	m_save->setEnabled(editing && have && !pending);
	/* ONE OF TWO VERSIONS IS TRASHED OR RESTORED by its row (sec 2011), the
	 * other going to its history, as keeping it does. */
	const bool version_row = have && m_open_row >= 0 && !shared();

	m_trash_button->setEnabled((editing || version_row) && have && !m_trash);
	m_restore->setEnabled((editing || version_row) && have && m_trash);
	m_pin->setEnabled(editing && have && !m_trash);
	m_pin->setText((m_flags & FZN_NOTE_FLAG_PINNED) ? QStringLiteral("Unpin")
	                                                : QStringLiteral("Pin"));
	m_archive->setEnabled(editing && have && !m_trash);
	m_archive->setText((m_flags & FZN_NOTE_FLAG_ARCHIVED) ? QStringLiteral("Unarchive")
	                                                      : QStringLiteral("Archive"));
	m_empty->setEnabled(editing);
	/* A ROW ASKING ABOUT A TREE NO LONGER EDITABLE GOES WITH IT. */
	if (!editing) {
		m_empty_bar->hide();
		m_folder_row->hide();
	}
	m_import->setEnabled(editing);
	m_export->setEnabled(editing);
	m_attach->setEnabled(editing);
	m_fetch_file->setEnabled(!m_ref.isEmpty());
	m_save_file->setEnabled(!m_ref.isEmpty());
	/* WHAT BELONGS TO ANOTHER MODE IS NOT SHOWN (sec 1800): on a phone the
	 * notebook was twenty-one buttons, most of them greyed -- Restore and
	 * Empty trash with no trash shown, Move here with nothing cut, a file's
	 * two with no file. A button the chosen note decides stays, greyed,
	 * so the rows do not move under a finger as notes are chosen; one a
	 * mode decides comes with the mode, as a mail client's Empty trash
	 * comes with its trash. */
	m_restore->setVisible(m_trash);
	m_empty->setVisible(m_trash);
	m_trash_button->setVisible(!m_trash);
	m_pin->setVisible(!m_trash);
	m_archive->setVisible(!m_trash);
	m_cut_button->setVisible(!m_trash);
	m_move_here->setVisible(!m_trash && !m_cut.isEmpty());
	m_fetch_file->setVisible(!m_ref.isEmpty());
	m_save_file->setVisible(!m_ref.isEmpty());
	m_share->setEnabled(editing && have);
	m_unshare->setEnabled(editing && have);
	m_share_to->setEnabled(editing);
	m_warning->setVisible(editing && have);
	m_share_bar->setVisible(editing && have);
	m_item_bar->setVisible((editing && have && m_is_list) || asking);
	m_item_said->setVisible(asking && !m_item_said->text().isEmpty());
	m_history_bar->setVisible(have);
}

/* ---- history, sec 603 ------------------------------------------------------ */

/* `MS,WRITER,here|pending,TITLE` as a person reads it: when, by whom, and
 * the title it had. */
void fzn_notebook_view::refresh_history()
{
	QStringList versions, items;
	size_t from = 0, total = 0, guard;
	int keep = m_viewing, i;
	/* ONLY WHEN SOMETHING MOVED, sec 1205: the node opens every version
	 * of the note to list them, and a host refreshes every two seconds. A
	 * version is a write, which moves the notes' stamp; asked here rather
	 * than taken from the last refresh, since an edit made through this
	 * view reaches this without one. No stamp, and it is listed each
	 * time, as before. */
	uint64_t stamp = 0;
	const QString of = m_tree + QLatin1Char('/') + m_open;

	if (fzn_rpc_notes_stamp(&m_rpc->c, &stamp) != FZN_RPC_OK)
		stamp = 0;
	if (stamp && stamp == m_history_stamp && of == m_history_of)
		return;
	m_history_stamp = stamp;
	m_history_of = of;

	/* THIS USER'S OWN NOTES: the node keeps no history of a contact's. */
	if (!m_open.isEmpty() && !shared())
		for (guard = 0; guard < 256u; guard++) {
			QString detail;
			QStringList w;

			if (ask(QStringLiteral("list history %1 %2").arg(m_open).arg(from), &detail) != 1)
				break;
			w = detail.split(QLatin1Char(' '), Qt::SkipEmptyParts);
			total = w.value(0).toULongLong();
			/* A TITLE MAY HOLD ESCAPED SPACES ONLY, so a word is an item. */
			for (i = 2; i < w.size(); i++) {
				items << w[i];
				from++;
			}
			if (from >= total || w.size() <= 2)
				break;
		}
	/* BY THE DEVICE'S NAME, sec 2195: its key's first digits told nobody
	 * which of their machines wrote it. */
	QStringList writers;
	for (const QString &item : items)
		if (!writers.contains(item.section(QLatin1Char(','), 1, 1)))
			writers << item.section(QLatin1Char(','), 1, 1);
	m_writer_names = fzn_host_names(&m_rpc->c, writers);
	for (const QString &item : items)
		versions << version_label(item, true, m_writer_names);
	m_versions = versions;
	m_version_items = items;
	if (keep >= versions.size())
		keep = -1;
	/* BY DAY, sec 605: the days newest first, each with how many versions
	 * it holds, so a note edited all day still lists one day at a time. */
	m_updating = true;
	m_history_day->clear();
	m_history_day->addItem(QStringLiteral("Current version"), QString());
	for (i = items.size() - 1; i >= 0; i--) {
		QString day = version_day(items[i]);
		int at = m_history_day->findData(day), count = 1;

		if (at >= 0)
			continue;
		for (int j = i - 1; j >= 0; j--)
			count += version_day(items[j]) == day;
		m_history_day->addItem(QStringLiteral("%1 (%2)").arg(day).arg(count), day);
	}
	m_history_day->setEnabled(!versions.isEmpty());
	m_updating = false;
	choose(keep);
}

/* THE CHOOSERS ON VERSION `n`, -1 the current: its day, and among that
 * day's versions, newest first, itself. Neither change is taken for a
 * pick. */
void fzn_notebook_view::choose(int n)
{
	QString day = n >= 0 ? version_day(m_version_items.value(n)) : QString();
	int i;

	m_updating = true;
	m_history_day->setCurrentIndex(qMax(0, m_history_day->findData(day)));
	m_history->clear();
	for (i = m_version_items.size() - 1; n >= 0 && i >= 0; i--)
		if (version_day(m_version_items[i]) == day)
			m_history->addItem(version_label(m_version_items[i], false, m_writer_names), i);
	m_history->setCurrentIndex(n >= 0 ? m_history->findData(n) : -1);
	m_history->setEnabled(n >= 0);
	m_updating = false;
}

/* VERSION `n` IN THE EDITOR, read-only: its title, and its text where it is
 * a text and here. 0 when the node would not give it. */
bool fzn_notebook_view::show_version(int n)
{
	QString detail, get = QStringLiteral("get history %1 %2").arg(m_open).arg(n);
	QStringList f;
	int type;

	m_version_text = false;
	/* `TYPE FLAGS CREATED EDITED PARENT blob|pending LEN REACHABLE
	 * CONTESTED TITLE`, as `get note` answers since sec 828. */
	if (m_open.isEmpty() || shared() || ask(get, &detail) != 1)
		return false;
	f = detail.split(QLatin1Char(' '));
	type = f.value(0).toInt();
	/* THE EDITOR NOW HOLDS A VERSION, not an edit (sec 1003). */
	m_read_note.clear();
	m_title->setText(unescape(f.mid(9).join(QLatin1Char(' '))));
	m_body->clear();
	/* A CHECKLIST'S ITEMS AS THEY WERE, sec 604: shown, and not restored --
	 * putting them back an item at a time would leave a version per step. */
	if (type == FZN_NOTE_TYPE_LIST && f.value(5) != QStringLiteral("pending"))
		m_body->setPlainText(items_of(get, nullptr).join(QLatin1Char('\n')));
	if (type == FZN_NOTE_TYPE_NOTE && f.value(5) != QStringLiteral("pending")) {
		QTemporaryFile file;

		if (file.open()) {
			QString path = file.fileName();

			file.close();
			if (ask(QStringLiteral("%1 file %2").arg(get, path), &detail) == 1) {
				QFile in(path);

				if (in.open(QIODevice::ReadOnly)) {
					m_body->setPlainText(QString::fromUtf8(in.readAll()));
					m_version_text = true;
				}
			}
		}
	}
	m_viewing = n;
	m_title->setReadOnly(true);
	m_labels->setReadOnly(true);
	m_body->setReadOnly(true);
	m_save->setEnabled(false);
	m_restore_version->setEnabled(m_version_text);
	set_status(m_version_text
	                   ? QStringLiteral("An earlier version, read-only: %1. Restore it to make it "
	                                    "the note again.")
	                             .arg(m_versions.value(n))
	                   : QStringLiteral("An earlier version, read-only: %1.")
	                             .arg(m_versions.value(n)));
	return true;
}

bool fzn_notebook_view::view_version(int n)
{
	if (n < 0) {
		m_viewing = -1;
		set_status(QString());
		refresh_note();
		return true;
	}
	/* NOT OVER AN EDIT, sec 2195: saved, it is a version of its own, and the
	 * one asked for keeps its number, the list being oldest first. */
	if (!leave_edit()) {
		choose(-1);
		return false;
	}
	if (n >= m_versions.size() || !show_version(n)) {
		fail(QStringLiteral("That version could not be read."));
		return false;
	}
	choose(n);
	return true;
}

bool fzn_notebook_view::restore_version()
{
	QString why, title = m_title->text().replace(QLatin1Char('\n'), QLatin1Char(' '));
	QString which = m_versions.value(m_viewing);

	if (m_viewing < 0 || !m_version_text || shared() || m_open.isEmpty())
		return false;
	const QByteArray id = QByteArray::fromHex(m_open.toLatin1()), t = title.toUtf8(), body = m_body->toPlainText().toUtf8();
	bool done;

	/* BOTH AS ONE CHANGE, sec 1866, or the restore itself left a version nobody wrote.
	 * A text past what the call takes goes as it did, in two. */
	if (id.size() == 32 && !title.isEmpty() && body.size() <= FZN_RPC_NOTES_TEXT_MAX) {
		done = fzn_rpc_notes_edit(&m_rpc->c, reinterpret_cast<const uint8_t *>(id.constData()),
		                          FZN_RPC_NOTES_EDIT_TITLE | FZN_RPC_NOTES_EDIT_TEXT, t.constData(), (size_t)t.size(),
		                          body.constData(), (size_t)body.size())
		       == FZN_RPC_OK;
		if (!done)
			why = QString::fromUtf8(fzn_gui_rpc_silent(m_rpc));
	} else {
		done = (title.isEmpty() || note_set(m_open, FZN_RPC_NOTE_SET_TITLE, t, &why) == 1) && note_text(body, &why) == 1;
	}
	if (!done) {
		fail(QStringLiteral("The version was not restored: %1").arg(why));
		return false;
	}
	m_viewing = -1;
	set_status(QString());
	refresh_list();
	refresh_note();
	tell(QStringLiteral("Restored the version of %1.").arg(which));
	return true;
}

void fzn_notebook_view::refresh_shares()
{
	QStringList with;
	int i;

	m_shared_with->clear();
	if (shared())
		return;
	m_share_filling = true;
	m_share_to->clear();
	/* THROUGH THE TYPED CLIENT, sec 1198: in binary on a host's socket, and
	 * every contact and group -- `list contact` and `list group` asked
	 * with no FROM gave the first page alone, so past it a contact could
	 * not be chosen to share with. A contact the roster marks suspended,
	 * retired or absent is served nothing, so it is not offered (sec 489). */
	{
		fzn_rpc_peer_list_resp_t peers;

		memset(&peers, 0, sizeof peers);
		if (fzn_rpc_peer_list(&m_rpc->c, &peers) == FZN_RPC_OK)
			for (size_t k = 0; k < peers.count; k++)
				if (peers.entries[k].state == FZN_RPC_CONTACT_ACTIVE)
					m_share_to->addItem(
					        QString::fromUtf8(peers.entries[k].name, (int)peers.entries[k].name_len),
					        QStringLiteral("contact ")
					                + QString::fromLatin1(QByteArray(reinterpret_cast<const char *>(
					                                                         peers.entries[k].host_pubkey),
					                                                 32)
					                                              .toHex()));
		fzn_rpc_peer_list_release(&peers);
	}
	/* A group is shared with as `@NAME`, which reaches whoever is in it
	 * when they ask. sec 471. */
	{
		fzn_rpc_group_list_resp_t groups;

		memset(&groups, 0, sizeof groups);
		if (fzn_rpc_group_list(&m_rpc->c, &groups) == FZN_RPC_OK)
			for (size_t k = 0; k < groups.count; k++)
				m_share_to->addItem(QLatin1Char('@')
				                            + QString::fromUtf8(groups.entries[k].name,
				                                                (int)groups.entries[k].name_len),
				                    QStringLiteral("group ")
				                            + QString::fromLatin1(QByteArray(reinterpret_cast<const char *>(
				                                                                     groups.entries[k].chat_id),
				                                                             32)
				                                                          .toHex()));
		fzn_rpc_group_list_release(&groups);
	}
	/* THE ONE CHOSEN, by key, sec 2029: by its name a read that missed it
	 * left the first one listed chosen, and Share gave the note to them.
	 * Missing, nobody is chosen; the first listed stands only where
	 * nobody was chosen yet, and is then the one chosen. */
	i = m_share_pick.isEmpty() ? -1 : m_share_to->findData(m_share_pick);
	if (i >= 0 || !m_share_pick.isEmpty())
		m_share_to->setCurrentIndex(i);
	if (m_share_pick.isEmpty() && m_share_to->currentIndex() >= 0) {
		m_share_pick = m_share_to->currentData().toString();
		m_share_pick_name = m_share_to->currentText();
	}
	m_share_filling = false;
	if (m_open.isEmpty())
		return;
	/* WHERE THE OPEN NOTE GOES, through the typed client (sec 1200): in
	 * binary on a host's socket, every share where `list share` asked
	 * gave its first page alone -- and for a group, what a later member
	 * gets as it stands (sec 986). */
	{
		static fzn_rpc_notes_shares_resp_t shares;
		const QByteArray open = QByteArray::fromHex(m_open.toLatin1());

		if (open.size() != 32)
			return;
		/* UNREAD IS NOT UNSHARED, sec 2029: "Not shared." said of a
		 * note whose shares the node did not give. */
		if (fzn_rpc_notes_shares_outgoing(&m_rpc->c, &shares) != FZN_RPC_OK) {
			QString why = refused_words(m_rpc);

			if (why.endsWith(QLatin1Char('.')))
				why.chop(1);
			m_shared_with->setText(tr("Who this note is shared with could not be read: %1.").arg(why));
			return;
		}
		for (size_t k = 0; k < shares.count; k++) {
			const fzn_rpc_notes_shares_entry_t *e = &shares.entries[k];

			if (memcmp(e->subtree, open.constData(), 32) != 0)
				continue;
			QString to = QString::fromUtf8(e->peer, (int)e->peer_len);
			if (e->to_group)
				to = QLatin1Char('@') + to
				     + (e->backfill ? QStringLiteral(" (later members get earlier notes)")
				                    : QStringLiteral(" (later members get new notes only)"));
			with << to;
		}
	}
	m_shared_with->setText(with.isEmpty() ? QStringLiteral("Not shared.")
	                                      : QStringLiteral("Shared with %1.")
	                                                .arg(with.join(QStringLiteral(", "))));
}

/* ---- acting -------------------------------------------------------------- */

bool fzn_notebook_view::open_tree(const QString &contact)
{
	/* NOT OVER AN EDIT, sec 2195, as open_here: not left, the chooser goes back
	 * to the notes still shown. */
	if (!leave_edit()) {
		m_updating = true;
		m_trees->setCurrentIndex(m_trees->findData(m_tree));
		m_updating = false;
		return false;
	}
	m_tree = contact;
	m_path.clear();
	m_path_titles.clear();
	m_open.clear();
	refresh();
	return m_answered;
}

bool fzn_notebook_view::descend(const QString &id, const QString &title)
{
	if (!leave_edit())
		return false;
	m_path << id;
	m_path_titles << title;
	m_open.clear();
	refresh_list();
	refresh_note();
	refresh_shares();
	return m_answered;
}

bool fzn_notebook_view::ascend()
{
	if (m_path.isEmpty() || !leave_edit())
		return false;
	m_path.removeLast();
	m_path_titles.removeLast();
	m_open.clear();
	refresh_list();
	refresh_note();
	refresh_shares();
	return true;
}

/* WHERE A NOTE IS, sec 1663: its folders from the top down, by `get note`'s
 * parent, each with its title -- or false where one does not answer, or
 * the climb is past any notebook's depth or comes round again, `why` then
 * saying which (sec 2036). */
bool fzn_notebook_view::folders_of(const QString &id, QStringList *path, QStringList *titles, QString *why)
{
	const QString top(64, QLatin1Char('0'));
	QString at = id, detail;
	int depth;

	path->clear();
	titles->clear();
	why->clear();
	for (depth = 0; depth < 64; depth++) {
		/* `TYPE FLAGS CREATED EDITED PARENT blob|pending LENGTH REACHABLE
		 * CONTESTED TITLE`: the parent fifth, the title after the ninth. */
		const int asked = ask(QStringLiteral("get note %1").arg(at), &detail);
		if (asked != 1) {
			*why = asked < 0 ? tr("the node did not answer")
			                 : detail.isEmpty() ? tr("the node refused to read a folder") : detail;
			return false;
		}
		const QStringList f = detail.split(QLatin1Char(' '));
		if (f.size() < 9) {
			*why = tr("the node's answer for a folder could not be read");
			return false;
		}
		if (at != id) {
			path->prepend(at);
			titles->prepend(unescape(f.mid(9).join(QLatin1Char(' '))));
		}
		at = f[4];
		if (at == top)
			return true;
		if (at == id || path->contains(at)) {
			*why = tr("its folders come round again");
			return false;
		}
	}
	*why = tr("its folders go deeper than any notebook");
	return false;
}

/* THE OPEN NOTE SEEN, sec 1663: its row scrolled to in the list, and the
 * editor scrolled to in whatever scroller the host put the view in -- on a
 * phone the notebook is taller than the screen, and the editor below the
 * rows that act on the list. */
void fzn_notebook_view::reveal_open()
{
	QWidget *w;

	if (m_list->currentItem())
		m_list->scrollToItem(m_list->currentItem());
	for (w = parentWidget(); w; w = w->parentWidget())
		if (auto *scroller = qobject_cast<QScrollArea *>(w)) {
			scroller->ensureWidgetVisible(m_title);
			break;
		}
}

/* The row of the list shown holding note `id`, or null. */
int fzn_notebook_view::rows_of(const QString &id) const
{
	int i, n = 0;

	for (i = 0; i < m_list->count(); i++)
		n += m_list->item(i)->data(ROLE_ID).toString() == id;
	return n;
}

QListWidgetItem *fzn_notebook_view::row_of(const QString &id) const
{
	int i;

	for (i = 0; i < m_list->count(); i++)
		if (m_list->item(i)->data(ROLE_ID).toString() == id)
			return m_list->item(i);
	return nullptr;
}

bool fzn_notebook_view::open_note(const QString &id)
{
	QStringList path, titles;
	QString why;
	bool reached = true;
	/* NOT OVER AN EDIT, sec 2029, before the list goes to another folder --
	 * and before its row is found, a save listing the folder afresh. */
	if (id != m_open && !leave_edit())
		return false;
	QListWidgetItem *here = id.isEmpty() ? nullptr : row_of(id);

	/* OPENED FROM ELSEWHERE -- the agenda, the tasks, the address book,
	 * the mail, the calendar -- the list goes to the note's folder with its
	 * row chosen, sec 1663, as the terminal's Notes page does: before, it
	 * stayed where it was, and a person who tapped a meeting saw two folder
	 * names. This user's own notes, so a shared tree shown is left. */
	if (here) {
		/* WHERE THE LIST ALREADY IS: its row chosen, nothing asked. */
		m_updating = true;
		m_list->setCurrentItem(here);
		m_updating = false;
	} else if (!id.isEmpty() && !(reached = folders_of(id, &path, &titles, &why))) {
		/* ITS FOLDER NOT REACHED, sec 2036: the list stays where it was,
		 * and says so below -- before, the note was opened and true
		 * returned, and fuzzypickles' "New event" on a day then made the
		 * event in whichever folder Notes stood at, a shared one perhaps. */
	} else if (!id.isEmpty()) {
		if (shared()) {
			const int own = m_trees->findData(QString());

			m_updating = true;
			if (own >= 0)
				m_trees->setCurrentIndex(own);
			m_updating = false;
			m_tree.clear();
		}
		m_path = path;
		m_path_titles = titles;
		m_open = id;
		refresh_list();
	}
	const bool opened = open_here(id);

	reveal_open();
	/* OPEN, BUT NOT IN ITS FOLDER: false, so that what was to be done in
	 * the note's folder is not done in another, and said. */
	if (opened && !reached)
		fail(tr("The note is open, but its folder could not be found (%1); the list is still at %2.")
		             .arg(why, location()));
	return opened && reached;
}

bool fzn_notebook_view::open_version(const QString &id, int row)
{
	return open_here(id, row);
}

bool fzn_notebook_view::keep_version()
{
	QString why;

	if (m_open.isEmpty() || m_open_row < 0 || shared())
		return false;
	/* THE VERSION KEPT, sec 1987: written again as it is, which names the
	 * other as what it is written over. */
	if (ask(QStringLiteral("set note %1 row %2 keep").arg(m_open).arg(m_open_row), &why) != 1) {
		fail(tr("This version was not kept: %1").arg(why));
		return false;
	}
	m_open_row = -1;
	refresh_list();
	open_here(m_open);
	say(tr("Kept this version; the other one is in the note's history."));
	set_status(tr("Kept this version; the other one is in the note's history."));
	return true;
}

bool fzn_notebook_view::open_afresh(const QString &id)
{
	m_read_note.clear();
	return open_here(id);
}

bool fzn_notebook_view::open_here(const QString &id, int row)
{
	/* NOT OVER AN EDIT, sec 2029: another note opened -- an attachment just
	 * made, a row chosen -- threw away what was typed in this one. Saved
	 * first; refused, this one stays, its row chosen again. */
	if (!leave_edit()) {
		QListWidgetItem *here = row_of(m_open);

		m_updating = true;
		if (here)
			m_list->setCurrentItem(here);
		m_updating = false;
		return false;
	}
	/* THE LAST ACT'S ANSWER was about another note. */
	if (id != m_open)
		fzn_keep_answer::drop(m_status);
	/* OPENED IS READ AFRESH, the same note too: asked for by name, unlike a
	 * refresh, which keeps an unsaved edit (sec 1003). */
	m_read_note.clear();
	m_open = id;
	m_open_row = row;
	m_viewing = -1;
	refresh_note();
	refresh_shares();
	return !m_open.isEmpty();
}

void fzn_notebook_view::keep_draft()
{
	if (!m_drafting)
		return;
	m_draft_title = m_title->text();
	m_draft_body = m_body->toPlainText();
}

QString fzn_notebook_view::draft_title_or(const QString &otherwise)
{
	keep_draft();
	return m_drafting && !m_draft_title.trimmed().isEmpty() ? m_draft_title.trimmed() : otherwise;
}

bool fzn_notebook_view::new_note_typed()
{
	const QString title = draft_title_or(QStringLiteral("Untitled"));
	const QString body = m_drafting ? m_draft_body : QString();
	const bool typed = m_drafting;

	/* REFUSED, what was typed stays in the fields. */
	if (!new_note(title))
		return false;
	if (!typed)
		return true;
	m_draft_title.clear();
	m_draft_body.clear();
	m_drafts->keep();
	if (body.isEmpty())
		return true;
	/* ITS TEXT AS AN EDIT of the note just made: a save refused says why, and
	 * leaves it there unsaved. */
	m_body->setPlainText(body);
	if (!save())
		return false;
	say(QStringLiteral("Made the note %1.").arg(title));
	return true;
}

bool fzn_notebook_view::new_note(const QString &title)
{
	QString id;
	QString one_line = QString(title).replace(QLatin1Char('\n'), QLatin1Char(' '));

	if (shared() || one_line.isEmpty() || !leave_edit())
		return false;
	if (note_add(FZN_NOTE_TYPE_NOTE, one_line, &id) != 1) {
		fail(QStringLiteral("The note was not made: %1").arg(id));
		return false;
	}
	m_open = id;
	m_viewing = -1;
	refresh_list();
	refresh_note();
	refresh_shares();
	say(QStringLiteral("Made the note %1.").arg(one_line));
	return true;
}

/* A TASK, sec 1629: made with its summary and no fields -- a to-do needs
 * no date -- then opened, its due day and the rest edited as lines. */
bool fzn_notebook_view::new_task(const QString &summary)
{
	QString id;
	QString one_line = QString(summary).replace(QLatin1Char('\n'), QLatin1Char(' '));

	if (shared() || one_line.isEmpty() || !leave_edit())
		return false;
	if (note_add(FZN_NOTE_TYPE_TASK, one_line, &id) != 1) {
		fail(QStringLiteral("The task was not made: %1").arg(id));
		return false;
	}
	m_open = id;
	m_viewing = -1;
	refresh_list();
	refresh_note();
	refresh_shares();
	say(QStringLiteral("Made the task %1.").arg(one_line));
	return true;
}

/* A CALENDAR EVENT, sec 1628: made on today's date, all day, then opened,
 * its start and the rest edited as lines. */
bool fzn_notebook_view::new_event(const QString &summary)
{
	QString id;
	QString one_line = QString(summary).replace(QLatin1Char('\n'), QLatin1Char(' '));

	if (shared() || one_line.isEmpty() || !leave_edit())
		return false;
	if (note_add(FZN_NOTE_TYPE_EVENT, one_line, &id) != 1) {
		fail(QStringLiteral("The event was not made: %1").arg(id));
		return false;
	}
	m_open = id;
	m_viewing = -1;
	refresh_list();
	refresh_note();
	refresh_shares();
	say(QStringLiteral("Made the event %1.").arg(one_line));
	return true;
}

/* AN EVENT ON A DAY, sec 1682: made as above, then its start the day
 * chosen, all day, saved -- what the person then edits. */
bool fzn_notebook_view::new_event(const QString &summary, const QDate &day)
{
	if (!day.isValid() || !new_event(summary))
		return false;
	m_body->setPlainText(QStringLiteral("start: %1").arg(day.toString(QStringLiteral("yyyyMMdd"))));
	if (!save())
		return false;
	/* ITS NAME IS WHAT IS WRITTEN NEXT, sec 2195, as after New event here. */
	start_in_title(summary);
	return true;
}

void fzn_notebook_view::start_in_title(const QString &placeholder)
{
	fzn_type_here(m_title);
	if (m_title->text() == placeholder)
		m_title->selectAll();
	else
		m_title->end(false);
}

/* AN ADDRESS-BOOK ENTRY, sec 1624: made with its name and no fields, then
 * opened, its fields edited as lines. */
bool fzn_notebook_view::new_person(const QString &name)
{
	QString id;
	QString one_line = QString(name).replace(QLatin1Char('\n'), QLatin1Char(' '));

	if (shared() || one_line.isEmpty() || !leave_edit())
		return false;
	if (note_add(FZN_NOTE_TYPE_PERSON, one_line, &id) != 1) {
		fail(QStringLiteral("The entry was not made: %1").arg(id));
		return false;
	}
	m_open = id;
	m_viewing = -1;
	refresh_list();
	refresh_note();
	refresh_shares();
	say(QStringLiteral("Made the entry %1.").arg(one_line));
	return true;
}

bool fzn_notebook_view::new_folder(const QString &title)
{
	QString id;
	QString one_line = QString(title).replace(QLatin1Char('\n'), QLatin1Char(' '));

	if (shared() || one_line.isEmpty())
		return false;
	if (note_add(FZN_NOTE_TYPE_FOLDER, one_line, &id) != 1) {
		fail(QStringLiteral("The folder was not made: %1").arg(id));
		return false;
	}
	refresh_list();
	say(QStringLiteral("Made the folder %1.").arg(one_line));
	return true;
}

bool fzn_notebook_view::new_list(const QString &title)
{
	QString id;
	QString one_line = QString(title).replace(QLatin1Char('\n'), QLatin1Char(' '));

	if (shared() || one_line.isEmpty() || !leave_edit())
		return false;
	if (note_add(FZN_NOTE_TYPE_LIST, one_line, &id) != 1) {
		fail(QStringLiteral("The list was not made: %1").arg(id));
		return false;
	}
	m_open = id;
	m_viewing = -1;
	refresh_list();
	refresh_note();
	refresh_shares();
	say(QStringLiteral("Made the list %1.").arg(one_line));
	return true;
}

bool fzn_notebook_view::add_item(const QString &text)
{
	QString why;
	QString one_line = QString(text).replace(QLatin1Char('\n'), QLatin1Char(' '));

	if (!m_is_list || one_line.isEmpty())
		return false;
	if (note_item(FZN_RPC_NOTE_ITEM_ADD, 0, one_line, &why) != 1) {
		fail(QStringLiteral("The item was not added: %1").arg(why));
		return false;
	}
	if (shared())
		m_asked_here.insert(one_line, -1);
	refresh_note();
	return true;
}

QString fzn_notebook_view::words_at(int index) const
{
	return m_body->document()->findBlockByNumber(index).text().mid(4);
}

bool fzn_notebook_view::item_now(int *index, const QString &was)
{
	int found = -1;

	refresh_note();
	const QStringList lines = m_body->toPlainText().split(QLatin1Char('\n'));
	if (!m_is_list || m_ticks.isEmpty())
		return false;
	for (int k = 0; k < qMin(lines.size(), m_ticks.size()); k++)
		if (lines[k].mid(4) == was && (found < 0 || qAbs(k - *index) < qAbs(found - *index)))
			found = k;
	if (found < 0) {
		fail(tr("\"%1\" is no longer in this list: it was changed on another device.").arg(was));
		return false;
	}
	*index = found;
	return true;
}

/* THE FIELD'S WORDS, by Enter or its button: a new item, or the one being
 * changed. The field keeps the keyboard, for the next. */
void fzn_notebook_view::item_entered()
{
	const QString words = m_item_text->text();

	if (m_changing < 0) {
		if (add_item(words))
			m_item_text->clear();
		return;
	}
	/* THE ITEM THE FIELD WAS GIVEN, sec 2209: the list goes on being read while it is written
	 * in, and another may stand at that line by now. */
	if (words == m_changing_was || change_item(m_changing, words, m_changing_was))
		change_item_started(-1);
}

/* ITEM `index` INTO THE FIELD to be changed, or the field back to a new one. */
void fzn_notebook_view::change_item_started(int index)
{
	const bool change = m_is_list && !shared() && index >= 0 && index < m_ticks.size();

	if (!change && m_changing < 0)
		return;
	m_changing = change ? index : -1;
	m_changing_was = change ? words_at(index) : QString();
	m_item_text->setText(m_changing_was);
	m_item_text->setPlaceholderText(QStringLiteral("New item"));
	m_add_item->setText(change ? tr("Save item") : QStringLiteral("Add item"));
	if (change)
		fzn_type_here(m_item_text);
}

bool fzn_notebook_view::change_item(int index, const QString &text)
{
	return change_item(index, text, words_at(index));
}

bool fzn_notebook_view::change_item(int index, const QString &text, const QString &was)
{
	QString why;
	const QString one_line = QString(text).replace(QLatin1Char('\n'), QLatin1Char(' '));

	if (shared() || !m_is_list || index < 0 || one_line.isEmpty() || !item_now(&index, was))
		return false;
	if (note_item(FZN_RPC_NOTE_ITEM_WORDS, index, one_line, &why) != 1) {
		fail(tr("The item was not changed: %1").arg(why));
		return false;
	}
	refresh_note();
	return true;
}

/* A LINE'S BOX PRESSED TICKS IT, sec 2195: the list is text, and the one way
 * was to put the cursor on a line and press a button under it. The box is as
 * wide as it is drawn, and to the edge beside it; the words place the cursor. */
bool fzn_notebook_view::eventFilter(QObject *watched, QEvent *event)
{
	if (m_is_list && m_toggle->isEnabled() && watched == m_body->viewport()
	    && (event->type() == QEvent::MouseButtonPress || event->type() == QEvent::MouseButtonRelease)) {
		auto *mouse = static_cast<QMouseEvent *>(event);
		const QPoint at = mouse->position().toPoint();

		if (mouse->button() == Qt::LeftButton && event->type() == QEvent::MouseButtonPress) {
			m_pressed_at = at;
		} else if (mouse->button() == Qt::LeftButton
		           && (at - m_pressed_at).manhattanLength() < QApplication::startDragDistance()) {
			QTextCursor line = m_body->cursorForPosition(at);

			line.movePosition(QTextCursor::StartOfBlock);
			const QRect first = m_body->cursorRect(line);
			line.movePosition(QTextCursor::NextCharacter, QTextCursor::MoveAnchor, 4);
			const QRect words = m_body->cursorRect(line);
			/* THE BOX AT THE RIGHT of an item in Hebrew or Arabic, sec 2370: a press among its
			 * words ticked it, and the cursor could not be put there. */
			const bool on_box = line.block().textDirection() == Qt::RightToLeft ? at.x() > words.right()
			                                                                   : at.x() < words.left();
			/* NOT BELOW THE LAST LINE, which the cursor goes to all the same. */
			if (on_box && at.y() >= first.top() && at.y() <= first.bottom()) {
				const int index = line.blockNumber();

				/* AFTER THE TEXT HAS HAD ITS EVENT: a tick writes it anew. */
				QMetaObject::invokeMethod(this, [this, index]() { (void)toggle_item(index); }, Qt::QueuedConnection);
			}
		}
	}
	return QWidget::eventFilter(watched, event);
}

bool fzn_notebook_view::toggle_item(int index)
{
	QString why;

	if (!m_is_list || index < 0 || index >= m_ticks.size())
		return false;
	const bool was = m_ticks[index];
	if (!item_now(&index, words_at(index)))
		return false;
	/* TICKED THERE ALREADY, as it was meant to be here. */
	if (m_ticks[index] != was)
		return true;
	if (note_item(m_ticks[index] ? FZN_RPC_NOTE_ITEM_UNTICK : FZN_RPC_NOTE_ITEM_TICK, index, QString(), &why)
	    != 1) {
		fail(QStringLiteral("The item was not changed: %1").arg(why));
		return false;
	}
	if (shared())
		m_asked_here.insert(m_body->document()->findBlockByNumber(index).text().mid(4), m_ticks[index] ? 0 : 1);
	refresh_note();
	return true;
}

/* WHAT BECAME OF A TICK OR AN ITEM in a list another shares, sec 2195: that it waits for
 * their device, and that it did not stay. */
void fzn_notebook_view::say_of_asked(const QStringList &items, int waiting)
{
	const QString whose = m_trees->currentText().startsWith(QStringLiteral("Shared by "))
	                              ? m_trees->currentText().mid(10)
	                              : m_trees->currentText();

	if (m_asked_of != m_open) {
		m_asked_of = m_open;
		m_asked_here.clear();
		m_item_said->clear();
	}
	if (waiting) {
		m_item_said->setText(tr("%n change(s) of yours wait(s) for a device of %1 to answer.", nullptr, waiting).arg(whose));
		m_asked_waited = true;
		return;
	}
	QStringList back;
	for (auto a = m_asked_here.constBegin(); a != m_asked_here.constEnd(); ++a) {
		const bool open = items.contains(QStringLiteral("[ ] ") + a.key()), ticked = items.contains(QStringLiteral("[x] ") + a.key());

		if (a.value() < 0 ? !open && !ticked : a.value() ? !ticked : !open)
			back << a.key();
	}
	if (back.isEmpty()) {
		/* ALL OF IT THERE: what did not stay is said until the list is left. */
		if (m_asked_waited)
			m_item_said->clear();
	} else {
		m_item_said->setText(tr("Not as you left it: %1. It was changed since by %2, or their device did not take your change.")
		                   .arg(back.join(QStringLiteral(", ")), whose));
		for (const QString &b : back)
			m_asked_here.remove(b);
	}
	m_asked_waited = false;
}

bool fzn_notebook_view::remove_item(int index)
{
	QString why;

	if (shared() || !m_is_list || index < 0 || index >= m_ticks.size() || !item_now(&index, words_at(index)))
		return false;
	if (note_item(FZN_RPC_NOTE_ITEM_REMOVE, index, QString(), &why) != 1) {
		fail(QStringLiteral("The item was not removed: %1").arg(why));
		return false;
	}
	refresh_note();
	return true;
}

bool fzn_notebook_view::cut()
{
	if (shared() || m_open.isEmpty() || m_trash)
		return false;
	m_cut = m_open;
	m_cut_title = m_title->text();
	refresh_note();
	tell(QStringLiteral("Cut %1; open the folder it goes to and move it there.")
	            .arg(m_cut_title));
	return true;
}

bool fzn_notebook_view::move_here()
{
	QString why;

	if (shared() || m_cut.isEmpty() || m_trash)
		return false;
	if (note_set(m_cut, FZN_RPC_NOTE_SET_PARENT,
	             parent_id() == QStringLiteral("top") ? QByteArray(32, 0) : QByteArray::fromHex(parent_id().toLatin1()),
	             &why)
	    != 1) {
		fail(QStringLiteral("Not moved: %1").arg(why));
		return false;
	}
	tell(QStringLiteral("Moved %1 to %2.")
	            .arg(m_cut_title, m_path_titles.isEmpty() ? QStringLiteral("the top")
	                                                      : m_path_titles.last()));
	m_cut.clear();
	m_cut_title.clear();
	refresh_list();
	refresh_note();
	return true;
}

bool fzn_notebook_view::save()
{
	QString why;
	QString title = m_title->text().replace(QLatin1Char('\n'), QLatin1Char(' '));

	/* OVER THE VERSION READ, sec 2011: each step of the save says it, so a
	 * version that came from another device while this was typed is kept
	 * beside it rather than written over unseen. */
	const fzn_rpc_note_at over = { -1, m_seen.size() == 16 ? reinterpret_cast<const uint8_t *>(m_seen.constData())
	                                                       : nullptr };

	if (shared() || m_open.isEmpty() || m_open_row >= 0)
		return false;
	/* ONLY WHAT CHANGED, sec 2195: every save wrote the title again, and the
	 * note's history offered two versions alike for each. */
	if (!title.isEmpty() && title != m_title_read
	    && note_set(m_open, FZN_RPC_NOTE_SET_TITLE, title.toUtf8(), &why, &over) != 1) {
		fail(QStringLiteral("The title was not saved: %1").arg(why));
		return false;
	}
	/* THE LABELS, sec 983, only when changed: each trimmed, empty ones
	 * dropped, one escaped word apiece; none clears them. */
	if (!m_labels->isReadOnly() && m_labels->text() != m_labels_read) {
		QByteArray labels;

		for (const QString &one : labels_typed(m_labels->text()))
			if (!one.trimmed().isEmpty()) {
				if (!labels.isEmpty())
					labels += '\0';
				labels += one.trimmed().toUtf8();
			}
		if (note_set(m_open, FZN_RPC_NOTE_SET_LABELS, labels, &why, &over) != 1) {
			fail(QStringLiteral("The labels were not saved: %1").arg(why));
			return false;
		}
		m_labels_read = m_labels->text();
	}
	/* THE TEXT IN PIECES, sec 1219, through the typed client: it may hold
	 * newlines and be far past one message. A folder has none to save. */
	/* A MAIL's TEXT IS THE MESSAGE, sec 1636, shown read; never saved. */
	if (m_body->isEnabled() && !m_is_list && !m_is_mail && m_body->toPlainText() != m_body_read) {
		QByteArray text = m_body->toPlainText().toUtf8();

		/* AN ENTRY's LINES BACK INTO ITS FIELDS, sec 1624; a line that
		 * does not read stops the save, named. */
		if (m_item_type && item_parse(m_item_type, m_body->toPlainText(), &text, &why) != 1) {
			fail(QStringLiteral("The entry was not saved: %1").arg(why));
			return false;
		}
		/* SAID IN WORDS, sec 2195: the node's own refusal of it is "malformed". */
		if (m_item_type == FZN_NOTE_TYPE_EVENT && fzn_item_valid(reinterpret_cast<const uint8_t *>(text.constData()), (size_t)text.size())
		    && !fzn_event_valid(reinterpret_cast<const uint8_t *>(text.constData()), (size_t)text.size())) {
			fail(tr("The entry was not saved: an event needs a start, the day it is on."));
			return false;
		}
		if (note_text(text, &why, &over) != 1) {
			fail(QStringLiteral("The text was not saved: %1").arg(why));
			return false;
		}
		m_body_read = m_body->toPlainText();
	}
	/* SAVED IS READ, sec 1003: the next refresh has nothing of this to keep. */
	if (!title.isEmpty())
		m_title_read = m_title->text();
	m_edits->keep();
	refresh_list();
	/* KEPT BESIDE ANOTHER DEVICE'S CHANGE, sec 2011: the save was over a
	 * version since changed there, so both are listed, said. */
	const QString saved = m_open_versions > 1
	                              ? tr("Saved. This note was changed on another device while you "
	                                   "edited it: both versions are listed, for you to keep one.")
	                              : QStringLiteral("Saved.");
	tell(saved);
	return true;
}

bool fzn_notebook_view::trash()
{
	QString why;
	/* THE VERSION OPEN, sec 2011, where the note has more than one: the
	 * node refuses to choose, and the other goes to the note's history. */
	const fzn_rpc_note_at which = { m_open_row, nullptr };
	const bool version = m_open_row >= 0;

	/* WITH WHAT WAS TYPED, sec 2195: a note taken back has its last words. */
	if (shared() || m_open.isEmpty() || !leave_edit())
		return false;
	if (note_set(m_open, FZN_RPC_NOTE_SET_TRASH, QByteArray(), &why, &which) != 1) {
		fail(QStringLiteral("Not moved to the trash: %1").arg(why));
		return false;
	}
	m_open.clear();
	m_open_row = -1;
	refresh_list();
	refresh_note();
	refresh_shares();
	if (version) {
		tell(tr("Moved to the trash as this version; the other one is in the note's history."));
		set_status(tr("Moved to the trash as this version; the other one is in the note's history."));
	} else {
		tell(QStringLiteral("Moved to the trash."));
	}
	return true;
}

bool fzn_notebook_view::restore()
{
	QString why;
	const fzn_rpc_note_at which = { m_open_row, nullptr };
	const bool version = m_open_row >= 0;

	if (shared() || m_open.isEmpty() || !leave_edit())
		return false;
	if (note_set(m_open, FZN_RPC_NOTE_SET_UNTRASH, QByteArray(), &why, &which) != 1) {
		fail(QStringLiteral("Not restored: %1").arg(why));
		return false;
	}
	m_open.clear();
	m_open_row = -1;
	refresh_list();
	refresh_note();
	if (version) {
		tell(tr("Restored as this version; the other one is in the note's history."));
		set_status(tr("Restored as this version; the other one is in the note's history."));
	} else {
		tell(QStringLiteral("Restored."));
	}
	return true;
}

void fzn_notebook_view::ask_empty_trash()
{
	if (!m_empty->isEnabled())
		return;
	m_empty_bar->show();
	m_empty_confirm->setFocus();
}

void fzn_notebook_view::ask_new_folder()
{
	if (!m_new_folder->isEnabled())
		return;
	m_folder_row->show();
	fzn_type_here(m_folder_name);
}

bool fzn_notebook_view::empty_trash()
{
	fzn_rpc_notes_empty_trash_resp_t out;

	if (shared() || !leave_edit())
		return false;
	/* THROUGH THE TYPED CLIENT, sec 1220. */
	if (fzn_rpc_notes_empty_trash(&m_rpc->c, &out) != FZN_RPC_OK) {
		m_answered = m_rpc->c.answered;
		fail(QStringLiteral("The trash was not emptied: %1").arg(refused_words(m_rpc)));
		return false;
	}
	m_answered = true;
	/* QUEUED and PENDING: what waits is waiting on other nodes, and says so. */
	if (out.pending > 0)
		tell(QStringLiteral("Emptying %1; %2 wait for the other nodes holding them.")
		            .arg(fzn_count_words(out.queued, "note", "notes"))
		            .arg(out.pending));
	else
		tell(QStringLiteral("Emptied %1.").arg(fzn_count_words(out.queued, "note", "notes")));
	m_open.clear();
	refresh_list();
	refresh_note();
	return true;
}

bool fzn_notebook_view::import_file(const QString &path) { return !shared() && import_file(path, parent_id()); }

bool fzn_notebook_view::import_file(const QString &path, const QString &to)
{
	auto *staged = new QTemporaryFile(fzn_staged_template("import"));

	if (path.isEmpty()) {
		delete staged;
		return false;
	}
	/* A PHONE'S PICKED EXPORT, staged for the node, every page reading the
	 * same copy (sec 1532) -- kept by the import until it ends. */
	const QString node_path = fzn_stage_in(path, *staged);
	if (node_path.isEmpty()) {
		delete staged;
		fail(QStringLiteral("Nothing was imported: %1 could not be read.").arg(qtkit_picked_name(path)));
		return false;
	}
	return import_node_path(node_path, to, staged);
}

/* AN IMPORT WHILE THE PERSON GOES ON, sec 1710: a page a step (sec 991)
 * from the event loop, how many read said between, its sums said when it
 * ends. `staged`, when given, is the import's to let go at its end. */
bool fzn_notebook_view::import_node_path(const QString &node_path, const QString &to, QTemporaryFile *staged)
{
	/* IMPORTED ALREADY UNDATED REFUSED PENDING ATTACHED UPDATED, summed over the
	 * pages, and the refused named as they came. */
	struct import {
		QString node_path, parent;
		std::unique_ptr<QTemporaryFile> staged;
		qulonglong sum[7] = { 0, 0, 0, 0, 0, 0, 0 };
		QStringList refused, unread;
		qulonglong from = 0;
		int page = 0;
	};
	if (m_work->running()) {
		delete staged;
		fail(QStringLiteral("Other work runs here; wait for it, or stop it."));
		return false;
	}
	auto st = std::make_shared<import>();
	st->node_path = node_path;
	st->parent = to;
	st->staged.reset(staged);
	/* THE END, said: what came across, what did not and why. */
	auto ended = [this, st]() {
		const qulonglong *sum = st->sum;

		m_stop->hide();
		QStringList lines;
		auto add = [this, &lines](const QString &line) {
			say(line);
			lines << line;
		};

		add(QStringLiteral("Imported %1; %2 here already.").arg(fzn_count_words(sum[0], "note", "notes"), sum[1] == 1 ? QStringLiteral("1 was") : QStringLiteral("%1 were").arg(sum[1])));
		/* A LATER REVISION, sec 1659: a moved meeting or a changed card
		 * written over the one held, said so the user knows which way it
		 * went. */
		if (sum[6] > 0)
			add(QStringLiteral("%1 replaced by a later revision in the file; "
			                   "the earlier one is kept in each item's history.")
			            .arg(sum[6] == 1 ? QStringLiteral("1 held item was") : QStringLiteral("%1 held items were").arg(sum[6])));
		if (sum[3] > 0) {
			add(QStringLiteral("%1 could not be imported: %2").arg(sum[3]).arg(st->refused.join(QStringLiteral(", "))));
			if (sum[4] > 0)
				add(QStringLiteral("%1 of them match notes whose content has not arrived "
				                   "here yet; import the same file again once it has.")
				            .arg(sum[4]));
		}
		/* NONE REFUSED, sec 2440: one held here cannot be read, so one of these may be it. */
		if (!st->unread.isEmpty())
			add(tr("Kept here since %1 and not readable on this device yet: if it is one of these, changed since, "
			       "it is here twice once it can be read.")
			            .arg(st->unread.join(QStringLiteral(", "))));
		/* WHAT CAME ACROSS WITHOUT ITS FILES, sec 985: said, so a picture
		 * or a recording is not lost without a word -- and a contact's
		 * photo past what an entry holds, still in the .vcf (sec 1699). */
		if (sum[5] > 0)
			add(QStringLiteral("%1 files that could not be brought across; "
			                   "they are still in the export.")
			            .arg(sum[5] == 1 ? QStringLiteral("1 imported note had") : QStringLiteral("%1 imported notes had").arg(sum[5])));
		refresh_list();
		/* EVERY LINE OF IT, sec 2195: what was not imported most of all. */
		m_status->setText(lines.join(QLatin1Char('\n')));
		m_status->setVisible(true);
	};
	m_stop->setText(QStringLiteral("Stop importing"));
	m_stop->show();
	m_work->start(
	        [this, st, ended]() {
		        QString detail;
		        QStringList f;
		        int i;

		        /* A PAGE AT A TIME, sec 991: `... ATTACHED UPDATED NEXT
		         * REASON,NAME ...`, NEXT the FROM to ask again with, 0 when
		         * done -- so the node answers its other callers between pages. */
		        if (ask(st->from ? QStringLiteral("add import %1 %2 %3").arg(st->parent).arg(st->from).arg(st->node_path)
		                         : QStringLiteral("add import %1 %2").arg(st->parent, st->node_path),
		                &detail)
		            != 1) {
			        fail(QStringLiteral("Nothing %1was imported: %2")
			                     .arg(st->page ? QStringLiteral("more ") : QString(), detail));
			        if (st->page)
				        ended();
			        else
				        m_stop->hide();
			        return (int)FZN_WORK_DONE;
		        }
		        st->page++;
		        /* What did not come across is named while the user still has
		         * the export, with why (sec 982), and PENDING of them will come
		         * across once their content is here (sec 578); ATTACHED since
		         * sec 985. */
		        f = detail.split(QLatin1Char(' '), Qt::SkipEmptyParts);
		        for (i = 0; i < 7; i++)
			        st->sum[i] += f.value(i).toULongLong();
		        for (i = 8; i < f.size(); i++) {
			        const int comma = f[i].indexOf(QLatin1Char(','));
			        const QString why = comma < 0 ? QString() : f[i].left(comma);
			        const QString name = unescape(comma < 0 ? f[i] : f[i].mid(comma + 1));

			        if (why == QLatin1String("unread")) {
				        if (!st->unread.contains(name))
					        st->unread << name;
				        continue;
			        }
			        if (why == QLatin1String("unparsed"))
				        st->refused << QStringLiteral("%1 (not readable)").arg(name);
			        else if (why == QLatin1String("too-long"))
				        st->refused << QStringLiteral("%1 (too long)").arg(name);
			        else if (why == QLatin1String("pending"))
				        st->refused << QStringLiteral("%1 (content not here yet)").arg(name);
			        else if (why == QLatin1String("failed"))
				        st->refused << QStringLiteral("%1 (could not be stored)").arg(name);
			        else
				        st->refused << name;
		        }
		        /* AS MANY PAGES AS IT TAKES, sec 2044: a page ends by its time
		         * too (sec 2013), some 15 mails against a store of 3000, so a
		         * count of pages is no bound -- at 4096 a large export was said
		         * "Imported" with the rest never read. A node that does not
		         * move on is the bound, and is said. */
		        {
			        const qulonglong next = f.value(7).toULongLong();

			        if (next && next <= st->from) {
				        ended();
				        fail(tr("The import stopped at entry %1: the node did not move on past it. "
				                "Import the same file again to bring in the rest.")
				                     .arg(st->from));
				        return (int)FZN_WORK_DONE;
			        }
			        st->from = next;
		        }
		        if (!st->from) {
			        ended();
			        return (int)FZN_WORK_DONE;
		        }
		        /* HOW FAR IT HAS GOT, between pages (sec 1705). The list
		         * refreshed at the end says its own status in its place. */
		        set_status(QStringLiteral("Importing: %1 read so far...").arg(st->sum[0] + st->sum[1] + st->sum[3]));
		        return (int)FZN_WORK_MORE;
	        },
	        [this, st]() {
		        m_stop->hide();
		        say(QStringLiteral("Stopped importing; %1 imported before it.").arg(fzn_count_words(st->sum[0], "note", "notes")));
		        refresh_list();
	        });
	return true;
}

bool fzn_notebook_view::attach_file(const QString &path, const QString &to)
{
	if (shared() || path.isEmpty())
		return false;
	if (m_work->running()) {
		fail(QStringLiteral("Other work runs here; wait for it, or stop it."));
		return false;
	}
	/* TAKEN A STEP AT A TIME (sec 1707) WHILE THE PERSON GOES ON (sec
	 * 1710): a phone's picked file's copy staged a chunk a step (sec 1532),
	 * the put begun in the node's queue and asked after -- or put the old
	 * way on a node without it -- then the attachment under the folder
	 * open, titled by the file's name. */
	struct attach {
		QString path, parent;
		std::unique_ptr<fzn_file_add_steps> taking;
	};
	auto st = std::make_shared<attach>();
	st->path = path;
	st->parent = to.isEmpty() ? parent_id() : to;
	st->taking.reset(new fzn_file_add_steps(&m_rpc->c, path, "attach"));
	m_stop->setText(QStringLiteral("Stop attaching"));
	m_stop->show();
	m_work->start(
	        [this, st]() {
		        const int next = st->taking->step();
		        if (next != FZN_WORK_DONE) {
			        if (!st->taking->said().isEmpty())
				        set_status(st->taking->said());
			        return next;
		        }
		        m_stop->hide();
		        if (!st->taking->ok()) {
			        fail(QStringLiteral("The file was not taken: %1").arg(st->taking->why()));
			        return (int)FZN_WORK_DONE;
		        }
		        /* THE ATTACHMENT THROUGH THE TYPED CLIENT, sec 1220. */
		        const QByteArray ref = st->taking->ref();
		        const QByteArray parent = QByteArray::fromHex(st->parent.toLatin1());
		        const QByteArray title = qtkit_picked_name(st->path).toUtf8();
		        uint8_t id[32];

		        if (fzn_rpc_note_attach(&m_rpc->c,
		                                parent.size() == 32 ? reinterpret_cast<const uint8_t *>(parent.constData())
		                                                    : nullptr,
		                                reinterpret_cast<const uint8_t *>(ref.constData()), title.constData(),
		                                (size_t)title.size(), id)
		            != FZN_RPC_OK) {
			        fail(QStringLiteral("The file was not attached: %1").arg(refused_words(m_rpc)));
			        return (int)FZN_WORK_DONE;
		        }
		        refresh_list();
		        say(QStringLiteral("Attached %1.").arg(QFileInfo(st->path).fileName()));
		        /* WITH THE NOTE STILL OPEN, that stays: what is being written goes on. */
		        if (!st->parent.isEmpty() && st->parent == m_open) {
			        m_under_note.clear();
			        show_under(true);
			        return (int)FZN_WORK_DONE;
		        }
		        (void)open_note(QString::fromLatin1(QByteArray(reinterpret_cast<const char *>(id), 32).toHex()));
		        return (int)FZN_WORK_DONE;
	        },
	        [this, st]() {
		        st->taking->cancel();
		        m_stop->hide();
		        say(QStringLiteral("Stopped attaching %1.").arg(qtkit_picked_name(st->path)));
	        });
	return true;
}

bool fzn_notebook_view::working() const { return m_work->running(); }

void fzn_notebook_view::stop() { m_work->cancel(); }

bool fzn_notebook_view::fetch_attachment()
{
	QString why;

	if (m_ref.isEmpty())
		return false;
	if (ask(QStringLiteral("fetch file %1").arg(m_ref), &why) != 1) {
		fail(QStringLiteral("The file is not being fetched: %1").arg(why));
		return false;
	}
	tell(QStringLiteral("Fetching %1.").arg(m_title->text()));
	return true;
}

bool fzn_notebook_view::save_attachment(const QString &path, const QString &of)
{
	const QByteArray ref = QByteArray::fromHex((of.isEmpty() ? m_ref : of).toLatin1());

	if (path.isEmpty() || ref.size() != 72)
		return false;
	if (m_work->running()) {
		fail(QStringLiteral("Other work runs here; wait for it, or stop it."));
		return false;
	}
	/* A PART A REQUEST (sec 1706) WHILE THE PERSON GOES ON (sec 1710): a
	 * film attached to a note held the node and this window for one whole
	 * export. A PHONE'S PICKED PLACE: the node writes a staged file, copied
	 * out at the end (sec 1532). */
	struct save {
		QByteArray ref, at;
		QString path;
		std::unique_ptr<QTemporaryFile> staged;
		uint64_t from = 0;
	};
	auto st = std::make_shared<save>();
	st->ref = ref;
	st->path = path;
	st->staged.reset(new QTemporaryFile(fzn_staged_template("save")));
	const QString node_path = fzn_stage_out(path, *st->staged);
	if (node_path.isEmpty()) {
		fail(QStringLiteral("The file was not saved: no place to stage it"));
		return false;
	}
	st->at = node_path.toUtf8();
	m_stop->setText(QStringLiteral("Stop saving"));
	m_stop->show();
	m_work->start(
	        [this, st]() {
		        fzn_rpc_blob_export_resp_t out;
		        uint64_t next = 0;
		        if (fzn_rpc_blob_export_part(&m_rpc->c, reinterpret_cast<const uint8_t *>(st->ref.constData()),
		                                     reinterpret_cast<const uint8_t *>(st->ref.constData()) + 32,
		                                     st->at.constData(), (size_t)st->at.size(), st->from, &next, &out)
		            != FZN_RPC_OK) {
			        m_stop->hide();
			        if (st->from)
				        QFile::remove(QString::fromUtf8(st->at));
			        fail(QStringLiteral("The file was not saved: %1").arg(refused_words(m_rpc)));
			        return (int)FZN_WORK_DONE;
		        }
		        st->from = next;
		        if (next) {
			        set_status(QStringLiteral("Saving: %1 of %2...")
			                           .arg(fzn_size_words(next), fzn_size_words(out.byte_len)));
			        return (int)FZN_WORK_MORE;
		        }
		        m_stop->hide();
		        if (!fzn_stage_out_done(st->path, *st->staged)) {
			        fail(QStringLiteral("The file was not saved: %1 could not be written.").arg(fzn_picked_shown(st->path)));
			        return (int)FZN_WORK_DONE;
		        }
		        say(QStringLiteral("Saved %1.").arg(fzn_picked_shown(st->path)));
		        return (int)FZN_WORK_DONE;
	        },
	        [this, st]() {
		        m_stop->hide();
		        QFile::remove(QString::fromUtf8(st->at));
		        say(QStringLiteral("Stopped saving %1; nothing was kept.").arg(qtkit_picked_name(st->path)));
	        });
	return true;
}

bool fzn_notebook_view::share_with(const QString &contact, int backfill)
{
	QString why;

	if (shared() || m_open.isEmpty() || contact.isEmpty())
		return false;
	if (note_share(contact, 1, contact.startsWith(QLatin1Char('@')) && backfill >= 0 ? (backfill ? 1 : 0) : -1,
	               &why)
	    != 1) {
		fail(QStringLiteral("Not shared: %1").arg(why));
		return false;
	}
	refresh_shares();
	tell(QStringLiteral("Shared with %1.").arg(contact));
	return true;
}

bool fzn_notebook_view::unshare_with(const QString &contact)
{
	QString why;

	if (shared() || m_open.isEmpty() || contact.isEmpty())
		return false;
	if (note_share(contact, 0, -1, &why) != 1) {
		fail(QStringLiteral("Not unshared: %1").arg(why));
		return false;
	}
	refresh_shares();
	/* SAID AGAIN AFTER, in the words the warning used before. */
	tell(QStringLiteral("No longer shared with %1; what they already fetched stays with them.")
	            .arg(contact));
	return true;
}

bool fzn_notebook_view::pin(bool on)
{
	QString why;

	if (shared() || m_open.isEmpty())
		return false;
	if (note_set(m_open, on ? FZN_RPC_NOTE_SET_PIN : FZN_RPC_NOTE_SET_UNPIN, QByteArray(), &why) != 1) {
		fail(QStringLiteral("Not changed: %1").arg(why));
		return false;
	}
	refresh_list();
	refresh_note();
	return true;
}

bool fzn_notebook_view::archive(bool on)
{
	QString why;

	if (shared() || m_open.isEmpty() || !leave_edit())
		return false;
	if (note_set(m_open, on ? FZN_RPC_NOTE_SET_ARCHIVE : FZN_RPC_NOTE_SET_UNARCHIVE, QByteArray(), &why) != 1) {
		fail(QStringLiteral("Not changed: %1").arg(why));
		return false;
	}
	/* IT LEAVES THIS VIEW for the other, so nothing stays open here. */
	m_open.clear();
	refresh_list();
	refresh_note();
	tell(on ? QStringLiteral("Archived.") : QStringLiteral("Back from the archive."));
	return true;
}

void fzn_notebook_view::show_archived(bool on)
{
	/* NOT OVER AN EDIT, sec 2195: the box goes back, the edit still open. */
	if (on != m_archived && !leave_edit()) {
		m_show_archived->setChecked(m_archived);
		return;
	}
	m_archived = on;
	if (m_show_archived->isChecked() != on)
		m_show_archived->setChecked(on);
	m_open.clear();
	refresh_list();
	refresh_note();
}

void fzn_notebook_view::show_trash(bool on)
{
	if (on != m_trash && !leave_edit()) {
		m_show_trash->setChecked(m_trash);
		return;
	}
	m_trash = on;
	if (m_show_trash->isChecked() != on)
		m_show_trash->setChecked(on);
	m_open.clear();
	refresh_list();
	refresh_note();
}

/* ---- what is on screen ---------------------------------------------------- */

QString fzn_notebook_view::status() const
{
	return m_status->text();
}

QString fzn_notebook_view::location() const
{
	return m_location->text();
}

QString fzn_notebook_view::title_text() const
{
	return m_title->text();
}

QStringList fzn_notebook_view::tree_choices() const
{
	QStringList out;
	int i;

	for (i = 0; i < m_trees->count(); i++)
		out << m_trees->itemText(i);
	return out;
}

QString fzn_notebook_view::labels_text() const
{
	return m_labels->text();
}

void fzn_notebook_view::set_labels_text(const QString &text)
{
	m_labels->setText(text);
}

QString fzn_notebook_view::body_text() const
{
	return m_body->toPlainText();
}

QStringList fzn_notebook_view::share_targets() const
{
	QStringList all;
	int i;

	for (i = 0; i < m_share_to->count(); i++)
		all << m_share_to->itemText(i);
	return all;
}

QString fzn_notebook_view::shared_with() const
{
	return m_shared_with->text();
}

QString fzn_notebook_view::warning() const
{
	return m_warning->isHidden() ? QString() : m_warning->text();
}

bool fzn_notebook_view::editable() const
{
	return !m_title->isReadOnly() && m_save->isEnabled();
}

QStringList fzn_notebook_view::listed_texts() const
{
	QStringList texts;
	int i;

	for (i = 0; i < m_list->count(); i++)
		texts << m_list->item(i)->text();
	return texts;
}

QStringList fzn_notebook_view::listed_ids() const
{
	QStringList ids;
	int i;

	for (i = 0; i < m_list->count(); i++)
		ids << m_list->item(i)->data(ROLE_ID).toString();
	return ids;
}
