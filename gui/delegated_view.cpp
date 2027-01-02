/* Work any of a person's machines may do: gui/delegated_view.h, sec 2212. */
#include "delegated_view.h"
#include "answer_near.h"
#include "combo.h"
#include "compact.h"
#include "keep_place.h"
#include "later_when.h"
#include "phone_layout.h"
#include "plain_label.h"
#include "span_words.h"
#include "tab_as_read.h"
#include "type_here.h"

#include "rpc_ask.h"

#include <qtkit/qtkit_field.h>
#include <qtkit/qtkit_flow_layout.h>
#include <qtkit/qtkit_sheet.h>
#include <qtkit/qtkit_wrapping_label.h>

#include <QCheckBox>
#include <QCompleter>
#include <QDateEdit>
#include <QDateTime>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QMap>
#include <QPushButton>
#include <QRadioButton>
#include <QRegularExpression>
#include <QRegularExpressionValidator>
#include <QResizeEvent>
#include <QScrollArea>
#include <QScrollBar>
#include <QStackedWidget>
#include <QTableWidget>
#include <QTimeEdit>
#include <QTimer>
#include <QVBoxLayout>

#include <algorithm>
#include <functional>
#include <utility>

/* HOW LONG AFTER THE LAST KEY what is typed is asked of the node. */
#define ASK_AFTER_MS 400
/* A NAME CHANGES SELDOM, and asking at each refresh cost a request a time (sec 2007). */
#define NAMES_KEPT_S 300
/* THE MACHINES NAMED ONE BY ONE in a plan; the rest of a large estate is counted. */
#define NAMED_MOST 20

struct fzn_delegated_place {
	QString host, why, facts;
	quint32 place;
	bool there, spent;
	quint64 since_ms, after_ms;
};

/* WHAT THE NODE SAID to words asked of it: `why` what is wrong with them, in its own words. */
struct fzn_delegated_plan {
	int rc = FZN_RPC_OK;
	QString why;
	QList<fzn_delegated_place> places;
};

/* ----------------------------------------------------- a statement's words */

/* A VALUE AS A STATEMENT HOLDS IT, node/task.h: a space, a `%` and a control written %XX;
 * and a comma, where commas part it from the next (`listed`). */
static QString escaped(const QString &value, bool listed)
{
	QByteArray out;

	for (const char ch : value.toUtf8()) {
		const unsigned char b = (unsigned char)ch;

		if (b <= ' ' || b == '%' || b == 0x7fu || (listed && b == ','))
			out += '%' + QByteArray(1, ch).toHex();
		else
			out += ch;
	}
	return QString::fromUtf8(out);
}

static QString unescaped(const QString &value) { return QString::fromUtf8(QByteArray::fromPercentEncoding(value.toUtf8())); }

/* A NAME, of work, of an operation or of a fact: node/task.h's fzn_task_name_ok. */
static bool name_ok(const QString &name)
{
	static const QRegularExpression ok(QStringLiteral("\\A[a-z0-9._-]{1,64}\\z"));

	return ok.match(name).hasMatch();
}

/* `90s`, `15m`, `4h`, `30d` in a person's words; what is no such time as it stands. */
static QString length_words(const QString &raw)
{
	const QChar unit = raw.isEmpty() ? QChar() : raw.back();
	const quint64 each = unit == QLatin1Char('s')   ? 1u
	                     : unit == QLatin1Char('m') ? 60u
	                     : unit == QLatin1Char('h') ? 3600u
	                     : unit == QLatin1Char('d') ? 86400u
	                                                : 0u;
	bool ok = false;
	const quint64 n = raw.left(raw.size() - 1).toULongLong(&ok);

	return ok && n && each && n <= 0xffffffffu / each ? fzn_span_words((uint32_t)(n * each)) : raw;
}

/* ONE CONDITION of `needs=`: "disk is at least 100". */
static QString need_words(const QString &raw)
{
	static const QRegularExpression parts(QStringLiteral("\\A([a-z0-9._-]+)(=|!=|>=|<=)?(.*)\\z"),
	                                      QRegularExpression::DotMatchesEverythingOption);
	const QRegularExpressionMatch m = parts.match(raw);
	const QString how = m.captured(2), value = unescaped(m.captured(3));

	if (!m.hasMatch())
		return raw;
	if (how == QLatin1String("="))
		return QObject::tr("%1 is %2").arg(m.captured(1), value);
	if (how == QLatin1String("!="))
		return QObject::tr("%1 is not %2").arg(m.captured(1), value);
	if (how == QLatin1String(">="))
		return QObject::tr("%1 is at least %2").arg(m.captured(1), value);
	if (how == QLatin1String("<="))
		return QObject::tr("%1 is at most %2").arg(m.captured(1), value);
	return QObject::tr("%1 is said, whatever it is").arg(m.captured(1));
}

/* ONE WISH of `best=`: "the most disk". */
static QString wish_words(const QString &raw)
{
	const QString how = raw.section(QLatin1Char(':'), 0, 0), what = raw.section(QLatin1Char(':'), 1);

	if (how == QLatin1String("most"))
		return QObject::tr("the most %1").arg(what);
	if (how == QLatin1String("least"))
		return QObject::tr("the least %1").arg(what);
	return QObject::tr("one whose %1 is %2")
	        .arg(what.section(QLatin1Char('='), 0, 0), unescaped(what.section(QLatin1Char('='), 1)));
}

static QString listed(const QString &raw, QString (*words)(const QString &), const QString &between)
{
	QStringList out;

	for (const QString &term : raw.split(QLatin1Char(',')))
		out << words(term);
	return out.join(between);
}

/* EACH WORD OF A STATEMENT and what it says; `with` as often as it is said. */
static QHash<QString, QStringList> words_of(const QString &text)
{
	QHash<QString, QStringList> out;

	for (const QString &word : text.split(QLatin1Char(' '), Qt::SkipEmptyParts))
		out[word.section(QLatin1Char('='), 0, 0)] << word.section(QLatin1Char('='), 1);
	return out;
}

/* THE MOMENT `from=` IS, ms since 1970: what the machine that took the statement says it is, `phase`,
 * where that is a time of the clock; 0 where nobody has said yet. */
static qint64 moment_of(const QHash<QString, QStringList> &said)
{
	const QString from = said.value(QStringLiteral("from")).value(0), phase = said.value(QStringLiteral("phase")).value(0);

	return from.isEmpty() ? 0 : phase.isEmpty() ? from.toLongLong() : phase.toLongLong();
}

/* A STATEMENT IN SENTENCES, one for each thing said, in the order the form asks them: read
 * back so, a person sees whether it says what they meant. */
static QStringList statement_words(const QString &text)
{
	const QHash<QString, QStringList> said = words_of(text);
	const auto one = [&said](const char *word) { return said.value(QLatin1String(word)).value(0); };
	QStringList out;
	QString v;

	if (!(v = one("do")).isEmpty()) {
		QStringList given;

		for (const QString &arg : said.value(QStringLiteral("with")))
			given << QObject::tr("\"%1\"").arg(unescaped(arg));
		out << (given.isEmpty() ? QObject::tr("What is done is %1.").arg(v)
		                        : QObject::tr("What is done is %1, given %2.").arg(v, given.join(QObject::tr(" and "))));
	}
	if (!(v = one("needs")).isEmpty())
		out << (v == QLatin1String("nothing")
		                ? QObject::tr("Any machine that offers it may do it.")
		                : QObject::tr("A machine that offers it may do it where %1.")
		                          .arg(listed(v, need_words, QObject::tr(", and "))));
	if (!(v = one("best")).isEmpty())
		out << (v == QLatin1String("any") ? QObject::tr("None of those is better than another.")
		                                  : QObject::tr("The best is %1.").arg(listed(v, wish_words, QObject::tr(", then "))));
	if (!(v = one("wake")).isEmpty())
		out << (v == QLatin1String("no")
		                ? QObject::tr("A better machine that is off is not waited for.")
		                : QObject::tr("A better machine that is off is woken, and waited for %1.").arg(length_words(v)));
	if (!(v = one("until")).isEmpty())
		out << (v == QLatin1String("never")
		                ? QObject::tr("It is never too late to begin it.")
		                : QObject::tr("Not begun within %1 of its time, it is not done.").arg(length_words(v)));
	if (!(v = one("next")).isEmpty())
		out << QObject::tr("A machine that does not begin within %1 is passed by for the next one.").arg(length_words(v));
	if (!(v = one("alive")).isEmpty())
		out << QObject::tr("A machine doing it and silent for %1 has failed, and the next one does it.").arg(length_words(v));
	if (!(v = one("longest")).isEmpty())
		out << QObject::tr("A machine not done within %1 is stopped and has failed, and the next one does it.")
		               .arg(length_words(v));
	if (!(v = one("twice")).isEmpty())
		out << (v == QLatin1String("harmless")
		                ? QObject::tr("Two machines doing it at once would do no harm.")
		                : QObject::tr("Two machines doing it at once would do harm, so most of the machines asked have to "
		                              "agree before one begins."));
	if (!(v = one("from")).isEmpty())
		out << QObject::tr("It is not begun before %1.")
		               .arg(moment_of(said) ? QLocale().toString(QDateTime::fromMSecsSinceEpoch(moment_of(said)), QLocale::ShortFormat)
		                                    : v);
	if (!(v = one("after")).isEmpty())
		out << QObject::tr("It is done once each time %1 has been done.").arg(v);
	if (!(v = one("every")).isEmpty())
		out << QObject::tr("It is done again and again, %1 apart.").arg(length_words(v));
	return out;
}

/* EACH A LINE OF ITS OWN, seen to begin where the one before it wraps. */
static QString lines(const QStringList &sentences)
{
	return sentences.isEmpty() ? QString() : QStringLiteral("- ") + sentences.join(QStringLiteral("\n- "));
}

/* WHO WOULD DO IT, a line each; and of the rest what they lack, those that lack the same
 * together, since an estate of hundreds lacks one thing in most. */
static QString plan_words(const fzn_delegated_plan &plan, const std::function<QString(const QString &)> &host,
                          const QString &at_it = QString(), bool asks = false, bool follows = false)
{
	QStringList order, reasons, out;
	QHash<QString, QStringList> lacking;
	int may = 0;

	for (const fzn_delegated_place &p : plan.places) {
		const QString name = host(p.host);
		QString turn;

		if (!p.place) {
			if (!lacking.contains(p.why))
				reasons << p.why;
			lacking[p.why] << name;
			continue;
		}
		if (++may > NAMED_MOST && !p.spent)
			continue;
		if (p.host == at_it)
			turn = asks ? QObject::tr("would do it, and asks the others first") : QObject::tr("is doing it now");
		else if (p.spent)
			turn = QObject::tr("had its turn and failed, so it is passed over");
		else if (p.after_ms)
			turn = QObject::tr("after %1, if none before it has begun").arg(fzn_span_words((uint32_t)(p.after_ms / 1000u)));
		else
			turn = p.there ? QObject::tr("at once") : QObject::tr("as soon as it is on");
		if (!p.there)
			turn = QObject::tr("%1 (it is off now)").arg(turn);
		order << QObject::tr("%1. %2: %3").arg(p.place).arg(name, turn);
	}
	if (may > order.size())
		order << QObject::tr("And after them %n more.", nullptr, may - (int)order.size());
	out << (may ? order.join(QLatin1Char('\n')) : QObject::tr("None of your machines may do it as things stand."));
	/* WHEN, where that is to come: a time of the clock is read back as the day it is. */
	const quint64 since = plan.places.isEmpty() ? 0 : plan.places.first().since_ms;
	if (may && since > (quint64)QDateTime::currentMSecsSinceEpoch())
		out << QObject::tr("That is from %1.")
		               .arg(QLocale().toString(QDateTime::fromMSecsSinceEpoch((qint64)since), QLocale::ShortFormat));
	if (may && !since && follows)
		out << QObject::tr("That is once the work it comes after has been done.");
	for (const QString &why : reasons) {
		const QStringList &names = lacking[why];
		QString who = names.mid(0, NAMED_MOST).join(QObject::tr(", "));

		if (names.size() > NAMED_MOST)
			who = QObject::tr("%1 and %n more", nullptr, (int)names.size() - NAMED_MOST).arg(who);
		out << QObject::tr("Not %1: %2.").arg(who, why);
	}
	return out.join(QLatin1Char('\n'));
}

/* ------------------------------------------------------- the form's parts */

static qtkit_wrapping_label *wrapped(QWidget *parent, const QString &text = QString())
{
	auto *l = new qtkit_wrapping_label(parent);

	l->setTextFormat(Qt::PlainText);
	l->setWordWrap(true);
	l->setText(text);
	return l;
}

/* WHAT A LINE SAYS, and none there where it says nothing: a page taller than its rows gave
 * it a share of the room left over. */
static void say(QLabel *l, const QString &text)
{
	l->setText(text);
	l->setVisible(!text.isEmpty());
}

static void bold(QLabel *l)
{
	QFont f = l->font();

	f.setBold(true);
	l->setFont(f);
}

/* A CHOOSER WITH NOTHING CHOSEN until somebody does. */
static fzn_combo_box *chooser(QWidget *parent, const QString &name, const QString &ask, bool typed)
{
	auto *c = new fzn_combo_box(parent);

	c->setEditable(typed);
	c->setAccessibleName(name);
	c->setSizeAdjustPolicy(QComboBox::AdjustToMinimumContentsLengthWithIcon);
	/* TWO BESIDE EACH OTHER ON A COVER SCREEN, whatever its font: at eight, 2 px too wide on one machine. */
	c->setMinimumContentsLength(6);
	c->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);
	if (typed) {
		/* NOTHING PUT IN FOR THE PERSON as they type: "back" was made "backup". */
		c->setInsertPolicy(QComboBox::NoInsert);
		c->setCompleter(nullptr);
		c->lineEdit()->setPlaceholderText(ask);
		c->lineEdit()->setAccessibleName(name);
		qtkit_plain_typing(c);
	} else {
		c->setPlaceholderText(ask);
	}
	c->setCurrentIndex(-1);
	return c;
}

/* WHAT IS OFFERED IN A FIELD, what is typed there staying. */
static void offer(fzn_combo_box *c, const QStringList &names)
{
	QList<qtkit_combo_item> items;
	const QString typed = c->currentText();

	for (const QString &n : names)
		items << qtkit_combo_item{ n };
	if (qtkit_fill_combo(c, items, (int)names.indexOf(typed)) && c->currentText() != typed)
		c->setEditText(typed);
}

static void unchecked(QRadioButton *b)
{
	b->setAutoExclusive(false);
	b->setChecked(false);
	b->setAutoExclusive(true);
}

/* A LENGTH OF TIME: a number and what it counts, neither there until it is said. */
class length_edit : public QWidget {
public:
	std::function<void()> changed;

	/* `none` THE UNIT THAT TAKES IT BACK, for one that may be left out; "" for one that may not. */
	length_edit(QWidget *parent, const QString &name, const QString &none = QString()) : QWidget(parent)
	{
		auto *row = new QHBoxLayout(this);

		fzn_no_margins(row);
		m_number = new QLineEdit(this);
		m_number->setValidator(new QRegularExpressionValidator(QRegularExpression(QStringLiteral("[0-9]{0,9}")), m_number));
		m_number->setInputMethodHints(Qt::ImhDigitsOnly);
		m_number->setPlaceholderText(tr("how many"));
		m_number->setAccessibleName(tr("%1: how many").arg(name));
		m_unit = chooser(this, tr("%1: seconds, minutes, hours or days").arg(name), tr("of what"), false);
		m_unit->addItem(tr("seconds"), QStringLiteral("s"));
		m_unit->addItem(tr("minutes"), QStringLiteral("m"));
		m_unit->addItem(tr("hours"), QStringLiteral("h"));
		m_unit->addItem(tr("days"), QStringLiteral("d"));
		if (!none.isEmpty())
			m_unit->addItem(none, QString());
		m_unit->setCurrentIndex(-1);
		row->addWidget(m_number, 1);
		row->addWidget(m_unit, 1);
		connect(m_number, &QLineEdit::textChanged, [this]() { changed(); });
		connect(m_unit, QOverload<int>::of(&QComboBox::currentIndexChanged), [this](int) {
			if (m_unit->currentIndex() >= 0 && m_unit->currentData().toString().isEmpty())
				set(QString());
			changed();
		});
	}
	/* `90s`, or nothing where a part of it is not said. */
	QString text() const
	{
		return m_number->text().isEmpty() || m_unit->currentIndex() < 0 ? QString() : m_number->text() + m_unit->currentData().toString();
	}
	/* WHAT IS HALF SAID. */
	QString half() const
	{
		if (m_number->text().isEmpty() == (m_unit->currentIndex() < 0))
			return QString();
		return m_number->text().isEmpty() ? tr("Say how many.") : tr("Say whether that is seconds, minutes, hours or days.");
	}
	void set(const QString &raw)
	{
		m_number->setText(raw.left(raw.size() - 1));
		m_unit->setCurrentIndex(raw.isEmpty() ? -1 : m_unit->findData(raw.right(1)));
	}
	QWidget *first() const { return m_number; }

private:
	QLineEdit *m_number;
	fzn_combo_box *m_unit;
};

/* ONE OF TWO WAYS, and with the second a length of time where it has one. */
class way_edit : public QWidget {
public:
	std::function<void()> changed;

	/* `first_word` and `second_word` what the statement has for each, the second empty where
	 * it is the length of time. */
	way_edit(QWidget *parent, const QString &name, const QString &first, const char *first_word, const QString &second,
	         const char *second_word)
	    : QWidget(parent), m_words{ QLatin1String(first_word), QLatin1String(second_word) }
	{
		auto *col = new QVBoxLayout(this);

		fzn_no_margins(col);
		m_first = new QRadioButton(first, this);
		m_second = new QRadioButton(second, this);
		m_first->setAccessibleName(tr("%1: %2").arg(name, first));
		m_second->setAccessibleName(tr("%1: %2").arg(name, second));
		col->addWidget(m_first);
		col->addWidget(m_second);
		if (!*second_word) {
			m_length = new length_edit(this, name);
			m_length->changed = [this]() { changed(); };
			m_length->hide();
			col->addWidget(m_length);
		}
		connect(m_first, &QRadioButton::toggled, [this](bool) { told(); });
		connect(m_second, &QRadioButton::toggled, [this](bool on) {
			if (m_length)
				m_length->setVisible(on);
			told();
		});
		/* ASKED FOR BY THE PRESS, so the number can be typed at once. */
		connect(m_second, &QRadioButton::clicked, [this]() {
			if (m_length)
				fzn_type_here(m_length->first());
		});
	}
	QString text() const
	{
		return m_first->isChecked() ? m_words[0] : !m_second->isChecked() ? QString() : m_length ? m_length->text() : m_words[1];
	}
	QString half() const
	{
		if (!m_length || !m_second->isChecked())
			return QString();
		return m_length->text().isEmpty() && m_length->half().isEmpty() ? tr("Say how long.") : m_length->half();
	}
	void set(const QString &raw)
	{
		unchecked(m_first);
		unchecked(m_second);
		if (m_length)
			m_length->set(raw == m_words[0] ? QString() : raw);
		if (!raw.isEmpty())
			(raw == m_words[0] ? m_first : m_second)->setChecked(true);
	}
	QWidget *first() const { return m_length && m_second->isChecked() ? m_length->first() : (QWidget *)m_first; }

private:
	void told()
	{
		if (changed)
			changed();
	}
	QString m_words[2];
	QRadioButton *m_first, *m_second;
	length_edit *m_length = nullptr;
};

/* WHAT WAS ADDED, a sentence each with a Remove of its own: nothing to choose first, and no
 * list that scrolls inside a page that does. */
class added_rows : public QWidget {
public:
	std::function<void()> changed;

	added_rows(QWidget *parent, QString (*words)(const QString &)) : QWidget(parent), m_words(words)
	{
		m_col = new QVBoxLayout(this);
		fzn_no_margins(m_col);
		hide();
	}
	const QStringList &all() const { return m_all; }
	void set(const QStringList &all)
	{
		m_all = all;
		while (QLayoutItem *item = m_col->takeAt(0)) {
			/* GONE AFTER the press that took it away. */
			item->widget()->hide();
			item->widget()->deleteLater();
			delete item;
		}
		for (int i = 0; i < m_all.size(); i++) {
			auto *one = new QWidget(this);
			auto *row = new QHBoxLayout(one);
			auto *gone = new QPushButton(tr("Remove"), one);
			const QString words = m_words(m_all[i]);

			fzn_no_margins(row);
			row->addWidget(wrapped(one, words), 1);
			row->addWidget(gone, 0, Qt::AlignTop);
			gone->setAccessibleName(tr("Remove %1").arg(words));
			QObject::connect(gone, &QPushButton::clicked, this, [this, i]() {
				QStringList left = m_all;

				left.removeAt(i);
				set(left);
				changed();
			});
			m_col->addWidget(one);
		}
		setVisible(!m_all.isEmpty());
	}

private:
	QString (*m_words)(const QString &);
	QVBoxLayout *m_col;
	QStringList m_all;
};

/* WHAT THE MACHINES SAY OF THEMSELVES, read out of a plan: a fact, and which says what. */
typedef QMap<QString, QList<QPair<QString, QString>>> facts_t;

/* THE CONDITIONS, or the wishes: none, or those added one by one out of the facts there are. */
class terms_edit : public QWidget {
public:
	std::function<void()> changed;

	terms_edit(QWidget *parent, const QString &name, bool wishes, const QString &none, const QString &some)
	    : QWidget(parent), m_wishes(wishes)
	{
		auto *col = new QVBoxLayout(this);
		auto *what = new QHBoxLayout, *worth = new QHBoxLayout;

		fzn_no_margins(col);
		m_none = new QRadioButton(none, this);
		m_some = new QRadioButton(some, this);
		m_none->setAccessibleName(tr("%1: %2").arg(name, none));
		m_some->setAccessibleName(tr("%1: %2").arg(name, some));
		m_rows = new added_rows(this, wishes ? wish_words : need_words);
		m_rows->changed = [this]() { changed(); };
		m_box = new QWidget(this);
		auto *box = new QVBoxLayout(m_box);
		fzn_no_margins(box);
		m_fact = chooser(m_box, tr("%1: which fact").arg(name), tr("which fact"), true);
		m_how = chooser(m_box, tr("%1: how it is to be").arg(name), tr("how it is to be"), false);
		if (wishes) {
			m_how->addItem(tr("the most first"), QStringLiteral("most:"));
			m_how->addItem(tr("the least first"), QStringLiteral("least:"));
			m_how->addItem(tr("first where it is"), QStringLiteral("is:"));
		} else {
			m_how->addItem(tr("is"), QStringLiteral("="));
			m_how->addItem(tr("is not"), QStringLiteral("!="));
			m_how->addItem(tr("is at least"), QStringLiteral(">="));
			m_how->addItem(tr("is at most"), QStringLiteral("<="));
			m_how->addItem(tr("is said at all"), QString());
		}
		m_how->setCurrentIndex(-1);
		m_value = chooser(m_box, tr("%1: the value").arg(name), tr("what value"), true);
		m_add = new QPushButton(tr("Add"), m_box);
		m_add->setAccessibleName(wishes ? tr("Add this wish") : tr("Add this condition"));
		m_known = wrapped(m_box);
		what->addWidget(m_fact, 1);
		what->addWidget(m_how, 1);
		worth->addWidget(m_value, 1);
		worth->addWidget(m_add);
		box->addLayout(what);
		box->addLayout(worth);
		box->addWidget(m_known);
		m_box->hide();
		col->addWidget(m_none);
		col->addWidget(m_some);
		col->addWidget(m_rows);
		col->addWidget(m_box);
		connect(m_none, &QRadioButton::toggled, [this](bool) { told(); });
		connect(m_some, &QRadioButton::toggled, [this](bool on) {
			m_box->setVisible(on);
			m_rows->setVisible(on && !m_rows->all().isEmpty());
			told();
		});
		connect(m_fact, &QComboBox::currentTextChanged, [this](const QString &) {
			look();
			told();
		});
		connect(m_how, QOverload<int>::of(&QComboBox::currentIndexChanged), [this](int) {
			m_value->setEnabled(valued());
			told();
		});
		connect(m_value, &QComboBox::currentTextChanged, [this](const QString &) { told(); });
		connect(m_add, &QPushButton::clicked, [this]() { add(); });
		connect(m_value->lineEdit(), &QLineEdit::returnPressed, [this]() { add(); });
	}
	QString text() const
	{
		return m_none->isChecked() ? (m_wishes ? QStringLiteral("any") : QStringLiteral("nothing"))
		       : m_some->isChecked() ? m_rows->all().join(QLatin1Char(','))
		                             : QString();
	}
	/* CHOSEN AND NOT ADDED would be left out with nobody told. */
	QString half() const
	{
		if (!m_some->isChecked())
			return QString();
		if (!m_wrong.isEmpty())
			return m_wrong;
		/* HOW ALONE is nothing chosen: a chooser cannot be emptied, and a value not asked for
		 * is none. */
		return m_fact->currentText().isEmpty() && (!valued() || m_value->currentText().isEmpty())
		               ? QString()
		               : tr("Press Add to take this in, or empty it.");
	}
	void set(const QString &raw)
	{
		const bool none = raw == QLatin1String(m_wishes ? "any" : "nothing");

		unchecked(m_none);
		unchecked(m_some);
		m_rows->set(raw.isEmpty() || none ? QStringList() : raw.split(QLatin1Char(',')));
		emptied();
		if (!raw.isEmpty())
			(none ? m_none : m_some)->setChecked(true);
		m_rows->setVisible(!m_rows->all().isEmpty());
	}
	void know(const facts_t &facts, int machines)
	{
		m_facts = facts;
		m_machines = machines;
		offer(m_fact, facts.keys());
		look();
	}
	QWidget *first() const { return m_some->isChecked() ? (QWidget *)m_fact : (QWidget *)m_none; }

private:
	bool valued() const { return m_wishes ? m_how->currentData().toString() == QLatin1String("is:") : m_how->currentIndex() != 4; }
	void told()
	{
		m_wrong.clear();
		if (changed)
			changed();
	}
	void emptied()
	{
		m_fact->setCurrentIndex(-1);
		m_fact->setEditText(QString());
		m_how->setCurrentIndex(-1);
		m_value->setCurrentIndex(-1);
		m_value->setEditText(QString());
	}
	/* WHAT THE MACHINES SAY of the fact in the field, so that nobody guesses a value or what
	 * it is counted in. */
	void look()
	{
		const QString fact = m_fact->currentText().trimmed();
		QStringList values, said;

		if (fact.isEmpty()) {
			offer(m_value, {});
			m_known->setText(m_facts.isEmpty() ? tr("Your machines have said nothing of themselves yet.")
			                                   : tr("The facts offered are what your machines say of themselves."));
			return;
		}
		const QList<QPair<QString, QString>> by = m_facts.value(fact);
		for (const auto &one : by) {
			if (!values.contains(one.second))
				values << one.second;
			said << tr("%1 on %2", "a value, on a machine").arg(one.second, one.first);
		}
		offer(m_value, values);
		if (by.isEmpty()) {
			m_known->setText(m_wishes ? tr("None of your machines says its %1, so it would decide nothing.").arg(fact)
			                          : tr("None of your machines says its %1, so none could do the work.").arg(fact));
			return;
		}
		QString words = said.mid(0, NAMED_MOST / 2).join(QObject::tr(", "));
		if (said.size() > NAMED_MOST / 2)
			words = tr("%1 and %n more", nullptr, (int)said.size() - NAMED_MOST / 2).arg(words);
		/* WHAT fuzznet COUNTS IT IN, the two facts of its own with a unit. */
		words = fact == QLatin1String("memory") ? tr("Now, in MiB: %1.").arg(words)
		        : fact == QLatin1String("free") ? tr("Now, in GiB, to about an eighth, where that machine's user keeps files: %1.").arg(words)
		                                        : tr("Now: %1.").arg(words);
		if (m_machines > by.size())
			words += QLatin1Char(' ')
			         + tr("Machines that do not say it, and so count as not having it: %1.").arg(m_machines - (int)by.size());
		m_known->setText(words);
	}
	void add()
	{
		const QString fact = m_fact->currentText().trimmed(), value = m_value->currentText().trimmed();
		const QString how = m_how->currentData().toString();
		bool number = false;

		(void)value.toLongLong(&number);
		m_wrong.clear();
		if (fact.isEmpty())
			m_wrong = tr("Choose a fact first.");
		else if (!name_ok(fact))
			m_wrong = tr("A fact's name is small letters, digits, dots, - and _ alone.");
		else if (m_how->currentIndex() < 0)
			m_wrong = tr("Choose how %1 is to be.").arg(fact);
		else if (valued() && value.isEmpty())
			m_wrong = tr("Say what value %1 is to have.").arg(fact);
		else if (valued() && how.endsWith(QLatin1Char('=')) && (how[0] == QLatin1Char('>') || how[0] == QLatin1Char('<')) && !number)
			m_wrong = tr("\"At least\" and \"at most\" compare whole numbers, and %1 is none.").arg(value);
		if (!m_wrong.isEmpty()) {
			const QString wrong = m_wrong;

			changed();
			m_wrong = wrong;
			return;
		}
		QString raw = m_wishes ? how + fact : fact + how;
		if (valued())
			raw += (m_wishes ? QStringLiteral("=") : QString()) + escaped(value, true);
		if (!m_rows->all().contains(raw))
			m_rows->set(m_rows->all() + QStringList(raw));
		emptied();
		changed();
	}

	const bool m_wishes;
	facts_t m_facts;
	int m_machines = 0;
	QString m_wrong;
	QRadioButton *m_none, *m_some;
	added_rows *m_rows;
	QWidget *m_box;
	fzn_combo_box *m_fact, *m_how, *m_value;
	QPushButton *m_add;
	QLabel *m_known;
};

static QString argument_words(const QString &raw) { return QObject::tr("\"%1\"").arg(unescaped(raw)); }

/* THE ARGUMENTS, added one by one: each goes to the program whole, spaces and all. */
class arguments_edit : public QWidget {
public:
	std::function<void()> changed;

	arguments_edit(QWidget *parent, const QString &name) : QWidget(parent)
	{
		auto *col = new QVBoxLayout(this);
		auto *row = new QHBoxLayout;
		auto *add = new QPushButton(tr("Add"), this);

		fzn_no_margins(col);
		m_rows = new added_rows(this, argument_words);
		m_rows->changed = [this]() { changed(); };
		m_typed = new QLineEdit(this);
		m_typed->setAccessibleName(name);
		m_typed->setPlaceholderText(tr("one argument"));
		qtkit_plain_typing(m_typed);
		add->setAccessibleName(tr("Add this argument"));
		row->addWidget(m_typed, 1);
		row->addWidget(add);
		col->addWidget(m_rows);
		col->addLayout(row);
		const auto taken = [this]() {
			if (m_typed->text().isEmpty())
				return;
			const QString raw = escaped(m_typed->text(), false);
			m_typed->clear();
			m_rows->set(m_rows->all() + QStringList(raw));
			changed();
		};
		connect(add, &QPushButton::clicked, taken);
		connect(m_typed, &QLineEdit::returnPressed, taken);
		connect(m_typed, &QLineEdit::textChanged, [this]() { changed(); });
	}
	const QStringList &all() const { return m_rows->all(); }
	QString half() const { return m_typed->text().isEmpty() ? QString() : tr("Press Add to take this in, or empty it."); }
	void set(const QStringList &all)
	{
		m_rows->set(all);
		m_typed->clear();
	}
	QWidget *first() const { return m_typed; }

private:
	added_rows *m_rows;
	QLineEdit *m_typed;
};

/* --------------------------------------------------------------- the form */

class fzn_delegated_form : public QWidget {
public:
	/* The words of what is typed asked of the node, and a machine's name. */
	std::function<fzn_delegated_plan(const QString &name, const QString &text)> ask;
	std::function<QString(const QString &key)> host;
	/* WHY THE NODE WOULD NOT HAVE IT at the last check, where that is about no one field. */
	QString refused;
	/* THE WORK IT CHANGES, "" for new. */
	QString changes;

	explicit fzn_delegated_form(QWidget *parent) : QWidget(parent)
	{
		auto *col = new QVBoxLayout(this);
		auto *buttons = new QHBoxLayout;

		m_title = wrapped(this);
		bold(m_title);
		m_note = wrapped(this);
		m_scroll = new QScrollArea(this);
		m_scroll->setWidgetResizable(true);
		m_scroll->setFrameShape(QFrame::NoFrame);
		m_scroll->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
		m_scroll->setAccessibleName(tr("What the work needs said"));
		auto *held = new QWidget;
		auto *held_col = new QVBoxLayout(held);
		fzn_no_margins(held_col);
		m_col = new QVBoxLayout;
		held_col->addLayout(m_col);
		held_col->addStretch(1);
		m_scroll->setWidget(held);

		m_name = new QLineEdit(held);
		m_name->setPlaceholderText(tr("e.g. nightly-backup"));
		qtkit_plain_typing(m_name);
		connect(m_name, &QLineEdit::textChanged, [this]() { edited(); });
		asked("name", tr("What it is called"),
		      tr("A name you find it by: small letters, digits, dots, - and _."), m_name, m_name,
		      [this]() { return m_name->text().trimmed(); },
		      [this]() {
			      return m_name->text().trimmed().isEmpty() || name_ok(m_name->text().trimmed())
			                     ? QString()
			                     : tr("A name is small letters, digits, dots, - and _ alone, 64 at most.");
		      });
		auto *does = new QWidget(held);
		auto *does_col = new QVBoxLayout(does);
		fzn_no_margins(does_col);
		m_does = chooser(does, tr("What is done"), tr("choose or type an operation"), true);
		m_offered = wrapped(does);
		does_col->addWidget(m_does);
		does_col->addWidget(m_offered);
		connect(m_does, &QComboBox::currentTextChanged, [this](const QString &) {
			look();
			edited();
		});
		asked("do", tr("What is done"),
		      tr("An operation, by the name under which a program on your machines offers to do it."), does, m_does,
		      [this]() { return m_does->currentText().trimmed(); },
		      [this]() {
			      return m_does->currentText().trimmed().isEmpty() || name_ok(m_does->currentText().trimmed())
			                     ? QString()
			                     : tr("An operation's name is small letters, digits, dots, - and _ alone.");
		      });
		terms("needs", tr("Which machines may do it"),
		      tr("What a machine must have for it. One that does not say it has it, has it not."), false,
		      tr("Any that offers it"), tr("Only where all of this is so:"), &m_needs);
		terms("best", tr("Which of those is the best"),
		      tr("The best does it, and the next best where that fails. The first wish decides, and the second between those "
		         "alike in the first."),
		      true, tr("None is better than another"), tr("By these, the first deciding first:"), &m_best);
		way("wake", tr("Whether a better one that is off is waited for"),
		    tr("It is woken, and has this long to come on before the next one does the work."), tr("No, not waited for"), "no",
		    tr("Yes, for this long:"), "", &m_wake);
		way("until", tr("When it is too late to begin"),
		    tr("Past this after its time it is not done at all, and you are told."), tr("Never too late"), "never",
		    tr("After this long:"), "", &m_until);
		length("next", tr("How long each machine has to begin"),
		       tr("One that has not begun it by then is passed by for the next. 10 seconds at least."), &m_next, true);
		length("alive", tr("How long it may be silent while at it"),
		       tr("A machine doing it says so now and then. Silent for this long it has failed, and the next one does it. "
		          "3 minutes at least."),
		       &m_alive, true);
		length("longest", tr("How long doing it may take"),
		       tr("Past this it is stopped and has failed, and the next one does it. No shorter than the silence above."),
		       &m_longest, true);
		way("twice", tr("What two machines doing it at once would do"),
		    tr("Machines that cannot reach each other may each begin it. If that would do harm, one begins only once most of up "
		       "to five of your machines agree, and it waits while too few can be reached."),
		    tr("No harm: it is done twice"), "harmless", tr("Harm: it must never happen"), "harmful", &m_twice);
		auto *more = wrapped(held, tr("Only if you want it"));
		bold(more);
		m_col->addWidget(more);
		m_with = new arguments_edit(held, tr("What the operation is given"));
		m_with->changed = [this]() { edited(); };
		wanted("with", tr("What the operation is given"),
		       tr("Each argument as it is to reach the program, such as a folder. None: the program gets none."), m_with,
		       m_with->first(), [this]() { return m_with->half(); });
		length("every", tr("Done again each"), tr("Counted from its time. A day is 24 hours, so what is done at two is done at three in summer. "
		                                         "Left empty, it is done once."), &m_every, false);
		auto *from = new QWidget(held);
		auto *from_row = new qtkit_flow_layout(from, 0);
		m_later = new QCheckBox(tr("Not before:"), from);
		m_date = new QDateEdit(from);
		m_date->setDisplayFormat(QStringLiteral("yyyy-MM-dd"));
		m_date->setAccessibleName(tr("The day before which it is not begun"));
		m_time = new QTimeEdit(from);
		m_time->setDisplayFormat(QStringLiteral("HH:mm"));
		m_time->setAccessibleName(tr("The time before which it is not begun"));
		for (QWidget *w : { (QWidget *)m_later, (QWidget *)m_date, (QWidget *)m_time })
			from_row->addWidget(w);
		connect(m_later, &QCheckBox::toggled, [this](bool on) {
			m_date->setVisible(on);
			m_time->setVisible(on);
			edited();
		});
		connect(m_date, &QDateEdit::dateChanged, [this](QDate) { edited(); });
		connect(m_time, &QTimeEdit::timeChanged, [this](QTime) { edited(); });
		wanted("from", tr("When it is first to be done"), tr("Left off, its time is when you state it."), from, m_later,
		       []() { return QString(); });

		auto *after = new QWidget(held);
		auto *after_col = new QVBoxLayout(after);
		fzn_no_margins(after_col);
		m_after = chooser(after, tr("After which other work"), tr("after no other"), true);
		after_col->addWidget(m_after);
		connect(m_after, &QComboBox::currentTextChanged, [this](const QString &) { edited(); });
		wanted("after", tr("After which other work"),
		       tr("It is done once each time that other work has been done, by whichever machine is best for this. Then it has no time "
		          "of its own: leave the two above empty."),
		       after, m_after, [this]() {
			       const QString v = m_after->currentText().trimmed();

			       return v.isEmpty() || name_ok(v) ? QString() : tr("The name of one other piece of work, as the list has it.");
		       });

		m_told = new QWidget(this);
		auto *told = new QVBoxLayout(m_told);
		fzn_no_margins(told);
		auto *said_head = wrapped(m_told, tr("What you have said so far"));
		m_said = wrapped(m_told);
		auto *plan_head = wrapped(m_told, tr("Who would do it, in this order"));
		m_plan = wrapped(m_told);
		bold(said_head);
		bold(plan_head);
		for (QLabel *l : { (QLabel *)said_head, (QLabel *)m_said, (QLabel *)plan_head, (QLabel *)m_plan })
			told->addWidget(l);
		told->addStretch(1);
		m_beside = new QScrollArea(this);
		m_beside->setWidgetResizable(true);
		m_beside->setFrameShape(QFrame::NoFrame);
		m_beside->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
		m_beside->setAccessibleName(tr("What you have said, and who would do it"));
		m_middle = new QHBoxLayout;
		m_middle->addWidget(m_scroll, 3);
		m_middle->addWidget(m_beside, 2);

		m_state = new QPushButton(tr("State it"), this);
		m_back = new QPushButton(tr("Back to the list"), this);
		buttons->addWidget(m_state);
		buttons->addWidget(m_back);
		buttons->addStretch(1);
		col->addWidget(m_title);
		col->addWidget(m_note);
		col->addLayout(m_middle, 1);
		col->addLayout(buttons);

		m_settled = new QTimer(this);
		m_settled->setSingleShot(true);
		m_settled->setInterval(ASK_AFTER_MS);
		connect(m_settled, &QTimer::timeout, [this]() { check(); });
		place(false);
		fill(QString(), QString());
	}

	QPushButton *state_button() const { return m_state; }
	QPushButton *back_button() const { return m_back; }
	QString name() const { return m_name->text().trimmed(); }

	/* WHAT IS SAID, as a statement holds it. */
	QString text() const
	{
		QStringList out;

		for (const field &f : m_fields)
			if (f.needed && f.word != QLatin1String("name") && !f.text().isEmpty())
				out << f.word + QLatin1Char('=') + f.text();
		for (const QString &arg : m_with->all())
			out << QStringLiteral("with=") + arg;
		if (!m_every->text().isEmpty())
			out << QStringLiteral("every=") + m_every->text();
		if (m_later->isChecked())
			out << QStringLiteral("from=") + from_text();
		if (!m_after->currentText().trimmed().isEmpty())
			out << QStringLiteral("after=") + m_after->currentText().trimmed();
		return out.join(QLatin1Char(' '));
	}
	/* THE TIME AS IT WAS STATED while nobody sets another: the fields hold whole minutes. */
	QString from_text() const
	{
		const QDateTime at(m_date->date(), m_time->time()), was = QDateTime::fromMSecsSinceEpoch(m_from_ms);

		return !m_from.isEmpty() && at.date() == was.date() && at.time().hour() == was.time().hour()
		                       && at.time().minute() == was.time().minute()
		               ? m_from
		               : QString::number(at.toMSecsSinceEpoch());
	}
	/* WHETHER ANYTHING IS TYPED that another filling would take away. */
	bool typed() const { return !name().isEmpty() || !text().isEmpty(); }
	/* WHETHER IT SAYS WHAT IT WAS FILLED WITH, and no more. */
	bool untouched() const { return name() == changes && text() == m_filled; }
	/* THE WORK'S WORDS as the form was filled from them. */
	QString was;

	/* EMPTY, or the words of work there is to change. */
	void fill(const QString &named, const QString &words)
	{
		const QHash<QString, QStringList> said = words_of(words);
		const auto one = [&said](const char *word) { return said.value(QLatin1String(word)).value(0); };
		const qint64 hour = 3600000, now = QDateTime::currentMSecsSinceEpoch();
		const QString from = one("from");
		const QDateTime at = QDateTime::fromMSecsSinceEpoch(from.isEmpty() ? (now / hour + 1) * hour : moment_of(said));

		changes = named;
		was = words;
		m_name->setText(named);
		m_does->setCurrentIndex(-1);
		m_does->setEditText(one("do"));
		m_needs->set(one("needs"));
		m_best->set(one("best"));
		m_wake->set(one("wake"));
		m_until->set(one("until"));
		m_next->set(one("next"));
		m_alive->set(one("alive"));
		m_longest->set(one("longest"));
		m_twice->set(one("twice"));
		m_with->set(said.value(QStringLiteral("with")));
		m_every->set(one("every"));
		m_after->setCurrentIndex(-1);
		m_after->setEditText(one("after"));
		m_date->setDate(at.date());
		m_time->setTime(QTime(at.time().hour(), at.time().minute()));
		m_from = from;
		m_from_ms = moment_of(said);
		m_later->setChecked(!from.isEmpty());
		m_date->setVisible(!from.isEmpty());
		m_time->setVisible(!from.isEmpty());
		m_title->setText(named.isEmpty() ? tr("New work") : tr("Change %1").arg(named));
		m_note->setText(named.isEmpty() ? tr("All of this is for you to say. Nothing is filled in, since fuzznet cannot know "
		                                     "what your work needs.")
		                                : tr("Stated anew it begins again: a machine doing it now is stopped."));
		m_scroll->verticalScrollBar()->setValue(0);
		m_settled->stop();
		mark();
		m_filled = text();
	}

	/* THE OTHER WORK there is, to come after. */
	void others(QStringList names)
	{
		names.removeAll(changes);
		offer(m_after, names);
	}

	/* THE FACTS ASKED FOR as the form opens, by the question the command line's fact-list
	 * asks; every later plan brings them too. */
	void learn()
	{
		read_facts(ask(QStringLiteral("fact-list"),
		               QStringLiteral("do=fact-list needs=nothing best=any wake=no until=never next=1m alive=3m longest=1h "
		                              "twice=harmless")));
	}

	/* WHAT IS TYPED ASKED OF THE NODE: true where it could be stated. `*lacks` the first field
	 * that keeps it from it. */
	bool check(QWidget **lacks = nullptr)
	{
		const QString words = text();
		QWidget *first = nullptr;
		bool half = false;

		m_settled->stop();
		refused.clear();
		mark();
		for (const field &f : m_fields) {
			const bool wrong = !f.half().isEmpty();

			half = half || wrong;
			if (!first && (wrong || (f.needed && f.text().isEmpty())))
				first = f.input();
		}
		/* WHAT IS WRONG IS THE NODE'S TO SAY, also of words not all said yet; and where no name
		 * is typed the words are asked under one that is nobody's. */
		if (!words.isEmpty() && !half) {
			const fzn_delegated_plan p = ask(name_ok(name()) ? name() : QStringLiteral("unnamed"), words);

			if (p.rc == FZN_RPC_OK) {
				read_facts(p);
				if (!first)
					m_plan->setText(plan_words(p, host, QString(), false, !words_of(words).value(QStringLiteral("after")).isEmpty()));
			} else if (p.rc != FZN_RPC_ERR_MALFORMED || !p.why.startsWith(QLatin1String("it does not say "))) {
				field *const about = about_of(p.why);

				if (about)
					say(about->wrong, p.why);
				m_plan->setText(p.why);
				if (about)
					first = about->input();
				else
					refused = p.why;
			}
		}
		if (lacks)
			*lacks = first;
		return !first && refused.isEmpty();
	}
	void go_to(QWidget *input)
	{
		if (qobject_cast<QRadioButton *>(input))
			input->setFocus(); /* keyboard-not: a way to choose, not a field */
		else
			fzn_type_here(input);
		m_scroll->ensureWidgetVisible(input, 0, 4 * fontMetrics().height());
	}
	QString plan() const { return m_plan->text(); }

	/* WHAT IS SAID AND WHO WOULD DO IT, beside the fields or after them. */
	void place(bool narrow)
	{
		if (narrow && m_beside->widget() == m_told) {
			(void)m_beside->takeWidget();
			m_col->addWidget(m_told);
			m_told->show();
		} else if (!narrow && m_beside->widget() != m_told) {
			m_col->removeWidget(m_told);
			m_beside->setWidget(m_told);
		}
		m_beside->setVisible(!narrow);
	}

private:
	struct field {
		QString word, title;
		bool needed;
		QLabel *head, *wrong;
		std::function<QWidget *()> input;
		std::function<QString()> text, half;
	};

	/* ONE THING TO SAY: what it is, what that means, where it is said, and what is wrong. */
	void add_field(const char *word, bool needed, const QString &title, const QString &means, QWidget *edit,
	               std::function<QWidget *()> input, std::function<QString()> text, std::function<QString()> half)
	{
		QWidget *const held = m_scroll->widget();
		auto *box = new QVBoxLayout;
		field f = { QLatin1String(word), title, needed, wrapped(held, title), wrapped(held), std::move(input), std::move(text),
			    std::move(half) };

		bold(f.head);
		bold(f.wrong);
		box->addWidget(f.head);
		box->addWidget(wrapped(held, means));
		box->addWidget(edit);
		box->addWidget(f.wrong);
		/* A GAP between one thing and the next, so that a heading goes with what is under it. */
		m_col->addLayout(box);
		m_col->addSpacing(fontMetrics().height() / 2);
		m_fields << f;
	}
	void asked(const char *word, const QString &title, const QString &means, QWidget *edit, QWidget *input,
	           std::function<QString()> text, std::function<QString()> half)
	{
		input->setAccessibleName(title);
		add_field(word, true, title, means, edit, [input]() { return input; }, std::move(text), std::move(half));
	}
	void wanted(const char *word, const QString &title, const QString &means, QWidget *edit, QWidget *input,
	            std::function<QString()> half)
	{
		add_field(word, false, title, means, edit, [input]() { return input; }, []() { return QString(); }, std::move(half));
	}
	void terms(const char *word, const QString &title, const QString &means, bool wishes, const QString &none, const QString &some,
	           terms_edit **out)
	{
		terms_edit *const e = *out = new terms_edit(m_scroll->widget(), title, wishes, none, some);

		e->changed = [this]() { edited(); };
		add_field(word, true, title, means, e, [e]() { return e->first(); }, [e]() { return e->text(); }, [e]() { return e->half(); });
	}
	void way(const char *word, const QString &title, const QString &means, const QString &first, const char *first_word,
	         const QString &second, const char *second_word, way_edit **out)
	{
		way_edit *const e = *out = new way_edit(m_scroll->widget(), title, first, first_word, second, second_word);

		e->changed = [this]() { edited(); };
		add_field(word, true, title, means, e, [e]() { return e->first(); }, [e]() { return e->text(); }, [e]() { return e->half(); });
	}
	void length(const char *word, const QString &title, const QString &means, length_edit **out, bool needed)
	{
		length_edit *const e = *out = new length_edit(m_scroll->widget(), title, needed ? QString() : tr("not again"));

		e->changed = [this]() { edited(); };
		add_field(word, needed, title, means, e, [e]() { return e->first(); }, [e]() { return e->text(); },
		          [e]() { return e->half(); });
	}

	void edited()
	{
		if (!m_settled)
			return;
		mark();
		m_settled->start();
	}
	/* EACH THING NOT SAID YET MARKED SO, and no plan of words that have changed since. */
	void mark()
	{
		QStringList lacking;

		for (const field &f : m_fields) {
			const QString half = f.half();
			const bool open = f.needed && f.text().isEmpty();

			f.head->setText(open ? tr("%1 (not said yet)").arg(f.title) : f.title);
			say(f.wrong, half);
			if (open || !half.isEmpty())
				lacking << f.title;
		}
		const QStringList said = statement_words(text());
		m_said->setText(said.isEmpty() ? tr("Nothing yet.") : lines(said));
		m_plan->setText(lacking.isEmpty() ? tr("Being asked...")
		                                  : tr("Shown here, before anything is stated, once this is said:")
		                                            + QLatin1Char('\n') + lines(lacking));
	}
	/* THE FIELD the node's words are about: they begin with its word, `alive=2m is ...` or
	 * `alive is ...`. */
	field *about_of(const QString &why)
	{
		for (field &f : m_fields)
			if (why.startsWith(f.word + QLatin1Char('=')) || why.startsWith(f.word + QLatin1String(" is ")))
				return &f;
		return nullptr;
	}
	void read_facts(const fzn_delegated_plan &p)
	{
		facts_t facts;

		if (p.rc != FZN_RPC_OK)
			return;
		m_offers.clear();
		for (const fzn_delegated_place &one : p.places) {
			const QString name = host(one.host);

			for (const QString &word : one.facts.split(QLatin1Char(' '), Qt::SkipEmptyParts)) {
				const QString fact = word.section(QLatin1Char('='), 0, 0), value = unescaped(word.section(QLatin1Char('='), 1));

				if (!fact.startsWith(QLatin1String("do.")))
					facts[fact] << qMakePair(name, value);
				else if (value.toInt() > 0)
					m_offers[fact.mid(3)] << name;
			}
		}
		m_known = true;
		offer(m_does, m_offers.keys());
		look();
		m_needs->know(facts, (int)p.places.size());
		m_best->know(facts, (int)p.places.size());
	}
	/* WHO OFFERS the operation in the field, or that nobody does. */
	void look()
	{
		const QString does = m_does->currentText().trimmed();
		const QStringList by = m_offers.value(does);

		if (!m_known)
			say(m_offered, QString());
		else if (does.isEmpty())
			say(m_offered, m_offers.isEmpty()
			                           ? tr("No program on your machines offers to do anything yet. One is offered on a "
			                                "machine by: fuzznet task-run --name OPERATION -- COMMAND")
			                           : tr("Offered now: %1.").arg(QStringList(m_offers.keys()).join(tr(", "))));
		else if (by.isEmpty())
			say(m_offered, tr("No machine offers %1 now: the work would wait until one does.").arg(does));
		else
			say(m_offered, by.size() > NAMED_MOST / 2
			                           ? tr("Offered by %1 and %n more.", nullptr, (int)by.size() - NAMED_MOST / 2)
			                                     .arg(by.mid(0, NAMED_MOST / 2).join(tr(", ")))
			                           : tr("Offered by %1.").arg(by.join(tr(", "))));
	}

	QList<field> m_fields;
	QMap<QString, QStringList> m_offers;
	bool m_known = false;
	QString m_from, m_filled;
	qint64 m_from_ms = 0;
	QLabel *m_title, *m_note, *m_offered, *m_said, *m_plan;
	QScrollArea *m_scroll, *m_beside;
	QVBoxLayout *m_col;
	QHBoxLayout *m_middle;
	QWidget *m_told;
	QLineEdit *m_name;
	fzn_combo_box *m_does;
	terms_edit *m_needs, *m_best;
	way_edit *m_wake, *m_until, *m_twice;
	length_edit *m_next, *m_alive, *m_longest, *m_every;
	arguments_edit *m_with;
	QCheckBox *m_later;
	fzn_combo_box *m_after;
	QDateEdit *m_date;
	QTimeEdit *m_time;
	QPushButton *m_state, *m_back;
	QTimer *m_settled = nullptr;
};

/* --------------------------------------------------------------- the view */

fzn_delegated_view::fzn_delegated_view(fzn_notebook_view_ask_t ask, void *ask_ctx, QWidget *parent)
    : QWidget(parent), m_rpc(new fzn_gui_rpc)
{
	fzn_phone_layout_watch(this);
	fzn_gui_rpc_init(m_rpc, ask, ask_ctx);

	m_pages = new QStackedWidget(this);
	auto *page = new QWidget;
	m_list_box = new QWidget(page);
	auto *note = wrapped(m_list_box, tr("Work you state once. The best of your machines does it, and the next one where that fails."));
	m_table = new QTableWidget(0, 3, m_list_box);
	m_table->setHorizontalHeaderLabels({ tr("Work"), tr("How it stands"), tr("Next") });
	m_table->verticalHeader()->hide();
	m_table->verticalHeader()->setSectionResizeMode(QHeaderView::ResizeToContents);
	m_table->horizontalHeader()->setSectionResizeMode(0, QHeaderView::Interactive);
	m_table->horizontalHeader()->setSectionResizeMode(1, QHeaderView::Stretch);
	m_table->horizontalHeader()->setSectionResizeMode(2, QHeaderView::ResizeToContents);
	m_table->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
	m_table->setWordWrap(true);
	m_table->setSelectionBehavior(QAbstractItemView::SelectRows);
	m_table->setSelectionMode(QAbstractItemView::SingleSelection);
	m_table->setEditTriggers(QAbstractItemView::NoEditTriggers);
	m_table->setAccessibleName(tr("Work any of your machines may do"));
	m_new = new QPushButton(tr("New work..."), m_list_box);
	m_refresh = new QPushButton(tr("Refresh"), m_list_box);
	auto *list_buttons = new QHBoxLayout;
	list_buttons->addWidget(m_new);
	list_buttons->addWidget(m_refresh);
	list_buttons->addStretch(1);
	auto *list_col = new QVBoxLayout(m_list_box);
	fzn_no_margins(list_col);
	list_col->addWidget(note);
	list_col->addWidget(m_table, 1);
	list_col->addLayout(list_buttons);

	m_detail = new QWidget(page);
	m_detail->setAccessibleName(tr("The chosen work"));
	m_back = new QPushButton(tr("Back to the list"), m_detail);
	m_back->setAccessibleName(tr("Back from the chosen work to the list"));
	m_name = wrapped(m_detail);
	bold(m_name);
	m_how = wrapped(m_detail);
	m_again = new QPushButton(tr("Do it again now"), m_detail);
	m_change = new QPushButton(tr("Change..."), m_detail);
	m_drop = new QPushButton(tr("Drop"), m_detail);
	auto *acts = new qtkit_flow_layout(nullptr, 0);
	for (QPushButton *b : { m_again, m_change, m_drop })
		acts->addWidget(b);
	auto *scroll = new QScrollArea(m_detail);
	scroll->setWidgetResizable(true);
	scroll->setFrameShape(QFrame::NoFrame);
	scroll->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
	scroll->setAccessibleName(tr("What was stated, and who does it"));
	auto *held = new QWidget;
	auto *held_col = new QVBoxLayout(held);
	fzn_no_margins(held_col);
	auto *said_head = wrapped(held, tr("What was stated"));
	bold(said_head);
	m_statement = wrapped(held);
	m_plan_head = wrapped(held);
	bold(m_plan_head);
	m_plan = wrapped(held);
	for (QLabel *l : { (QLabel *)said_head, m_statement, m_plan_head, m_plan })
		held_col->addWidget(l);
	held_col->addStretch(1);
	scroll->setWidget(held);
	auto *detail_col = new QVBoxLayout(m_detail);
	fzn_no_margins(detail_col);
	detail_col->addWidget(m_back, 0, Qt::AlignLeft);
	detail_col->addWidget(m_name);
	detail_col->addWidget(m_how);
	detail_col->addLayout(acts);
	detail_col->addWidget(scroll, 1);
	auto *side = new QHBoxLayout(page);
	fzn_no_margins(side);
	side->addWidget(m_list_box, 3);
	side->addWidget(m_detail, 2);

	m_form = new fzn_delegated_form(this);
	fzn_no_margins(m_form->layout());
	m_form->ask = [this](const QString &name, const QString &text) { return ask_plan(name, text); };
	m_form->host = [this](const QString &key) { return host(key); };
	m_pages->addWidget(page);
	m_pages->addWidget(m_form);
	m_status = fzn_plain_label(this);
	m_status->setWordWrap(true);
	auto *col = new QVBoxLayout(this);
	col->addWidget(m_pages, 1);
	col->addWidget(m_status);

	/* BY WHAT IS SELECTED, not by the current cell: Tab into the list makes its first row
	 * current, and at a phone's width that opened it. */
	connect(m_table, &QTableWidget::itemSelectionChanged, [this]() {
		const QList<QTableWidgetItem *> cells = m_table->selectedItems();

		if (m_filling)
			return;
		m_chosen = cells.isEmpty() ? QString() : m_table->item(cells.first()->row(), 0)->text();
		show_chosen(true);
	});
	qtkit_choose_by_screen_reader(m_table, nullptr);
	connect(m_new, &QPushButton::clicked, [this]() { open_new(); });
	connect(m_refresh, &QPushButton::clicked, [this]() { refresh(); });
	connect(m_back, &QPushButton::clicked, [this]() { select(-1); });
	/* STOPPING A MACHINE AT IT is asked by pressing again; doing over what is done is not. */
	connect(m_again, &QPushButton::clicked, [this]() {
		const work *const w = chosen();

		if (w && (w->state == FZN_RPC_TASK_WORKING || w->state == FZN_RPC_TASK_CLAIMED) && !m_again_again.confirmed(w->name))
			m_status->setText(tr("A machine is doing %1. Press Do it again now once more to stop it there and have it done from "
			                     "the beginning.")
			                          .arg(w->name));
		else
			again();
	});
	connect(m_change, &QPushButton::clicked, [this]() {
		if (m_form->typed() && m_form->changes != m_chosen && !m_change_again.confirmed(m_chosen))
			m_status->setText(tr("What you typed for %1 has not been stated. Press Change again to let it go and change %2.")
			                          .arg(m_form->name().isEmpty() ? tr("new work") : m_form->name(), m_chosen));
		else
			open_change();
	});
	connect(m_drop, &QPushButton::clicked, [this]() {
		if (m_chosen.isEmpty())
			return;
		if (m_drop_again.confirmed(m_chosen))
			drop();
		else
			m_status->setText(tr("Press Drop again to drop %1: no machine does it any more, and one doing it now is stopped.")
			                          .arg(m_chosen));
	});
	connect(m_form->state_button(), &QPushButton::clicked, [this]() {
		const QString name = m_form->name();

		/* A NAME THERE IS ALREADY is that work, and what it says goes. */
		if (m_form->changes != name && named(name) && m_form->check() && !m_state_again.confirmed(name))
			m_status->setText(tr("There is work called %1 already. Press State it again to put this in its place, or give this "
			                     "another name.")
			                          .arg(name));
		/* CHANGED SINCE THE FORM WAS FILLED, sec 2420, from another window or device: what it
		 * says now goes only where the person says so. */
		else if (!name.isEmpty() && m_form->changes == name && m_form->check() && refresh() && named(name)
		         && named(name)->text != m_form->was && !m_state_again.confirmed(name))
			m_status->setText(tr("%1 was changed elsewhere since you began. Press State it again to put this in its place, or "
			                     "go back to the list to see what it says now.")
			                          .arg(name));
		else
			state();
	});
	connect(m_form->back_button(), &QPushButton::clicked, [this]() { close_form(); });
	fzn_answer_near(this, m_status);
	show_chosen(false);
	fzn_tab_as_read(this);
}

fzn_delegated_view::~fzn_delegated_view() { delete m_rpc; }

void fzn_delegated_view::answer_binary(int (*answer)(void *ctx, const uint8_t *msg, size_t len, uint8_t *reply,
                                                     size_t reply_cap, size_t *reply_len),
                                       void *ctx)
{
	m_rpc->c.binary_answer = answer;
	m_rpc->c.binary_ctx = ctx;
}

const fzn_delegated_view::work *fzn_delegated_view::named(const QString &name) const
{
	for (const work &w : m_work)
		if (w.name == name)
			return &w;
	return nullptr;
}

const fzn_delegated_view::work *fzn_delegated_view::chosen() const { return named(m_chosen); }

/* A MACHINE AS THE PERSON KNOWS IT: this device, a device of the estate by its name, two of
 * one name by their keys too, else its key's first digits. */
QString fzn_delegated_view::host(const QString &key) const
{
	const QString name = m_names.value(key.left(16));

	if (name.isEmpty())
		return tr("a host %1").arg(key.left(8));
	return m_names.keys(name).size() > 1 ? tr("%1 (%2)", "a name, and a key's first digits").arg(name, key.left(8)) : name;
}

void fzn_delegated_view::ask_names(const QStringList &keys)
{
	const qint64 now = QDateTime::currentSecsSinceEpoch();
	bool asked = now >= m_named_at && now - m_named_at < NAMES_KEPT_S;
	const char *rest = nullptr;
	size_t rest_len = 0;

	for (const QString &key : keys)
		asked = asked && m_named_for.contains(key.left(16));
	if (asked)
		return;
	for (const QString &key : keys)
		if (!m_named_for.contains(key.left(16)))
			m_named_for << key.left(16);
	auto *siblings = new fzn_gui_siblings;
	const bool known = fzn_gui_sibling_list(&m_rpc->c, siblings) == FZN_RPC_OK;
	m_named_at = known ? now : 0;
	if (known)
		for (size_t i = 0; i < siblings->count; i++)
			if (siblings->entries[i].name_len)
				m_names.insert(QString::fromLatin1(QByteArray((const char *)siblings->entries[i].host_pubkey, 8).toHex()),
				               QString::fromUtf8(siblings->entries[i].name, (int)siblings->entries[i].name_len));
	delete siblings;
	if (fzn_rpc_node(&m_rpc->c, "get", "identity", 8, &rest, &rest_len) == FZN_RPC_OK && rest_len >= 64)
		m_names.insert(QString::fromLatin1(rest, 16).toLower(), tr("this device"));
}

/* HOW IT STANDS, in a sentence, and what the machine that did it or tried it said. */
QString fzn_delegated_view::stands(const work &w) const
{
	const qint64 now = QDateTime::currentMSecsSinceEpoch();
	const QString by = w.by.isEmpty() ? tr("a machine") : host(w.by), since = fzn_due_words(w.since_ms, now);
	QString out;

	switch ((fzn_rpc_task_state_t)w.state) {
	case FZN_RPC_TASK_WAITING:
		if (w.since_ms)
			out = tr("Waits for its time, %1.").arg(since);
		else if (!w.undone.isEmpty())
			out = tr("Not done: %1.").arg(w.undone);
		else
			out = tr("Waits until %1 has been done.").arg(words_of(w.text).value(QStringLiteral("after")).value(0));
		break;
	case FZN_RPC_TASK_OPEN:
		if (!w.able)
			out = tr("Nobody can do it: none of your machines may, as things stand.");
		else if (w.tried >= w.able)
			out = tr("Nobody can do it: every machine that may has tried, and failed.");
		else if (!w.undone.isEmpty())
			out = tr("Not done: %1.").arg(w.undone);
		else
			out = tr("To be done since %1. Machines that may: %2, of which tried: %3.").arg(since).arg(w.able).arg(w.tried);
		break;
	case FZN_RPC_TASK_CLAIMED:
		out = tr("To be done by %1, which asks the others first.").arg(by);
		break;
	case FZN_RPC_TASK_WORKING:
		out = tr("Being done by %1, since %2.").arg(by, since);
		break;
	case FZN_RPC_TASK_DONE:
		out = tr("Done by %1, %2.").arg(by, since);
		break;
	case FZN_RPC_TASK_WRONG:
		out = tr("It can be done nowhere, found %1, and is tried no more.").arg(by);
		break;
	case FZN_RPC_TASK_LATE:
		out = tr("Nobody began it in time, so it was not done.");
		break;
	}
	if (!w.said.isEmpty())
		out += QLatin1Char(' ')
		       + (w.state == FZN_RPC_TASK_DONE || w.state == FZN_RPC_TASK_WRONG ? tr("It said: %1").arg(w.said)
		                                                                        : tr("Last said by %1: %2").arg(by, w.said));
	return out;
}

/* WHAT A PERSON SHOULD SEE FIRST: work that nobody does. */
static bool troubled(int state, const QString &undone)
{
	return !undone.isEmpty() || state == FZN_RPC_TASK_WRONG || state == FZN_RPC_TASK_LATE;
}

static void work_kept(void *ctx, const fzn_rpc_task_t *t)
{
	static_cast<QList<fzn_rpc_task_t> *>(ctx)->append(*t);
}

bool fzn_delegated_view::refresh()
{
	QList<fzn_rpc_task_t> got;
	fzn_keep_answer answer(m_status);

	if (fzn_rpc_task_list(&m_rpc->c, work_kept, &got) != FZN_RPC_OK) {
		m_status->setText(QString::fromUtf8(fzn_gui_rpc_silent(m_rpc)));
		fzn_keep_answer::said(m_status);
		return m_rpc->c.answered;
	}
	QStringList keys, shown;
	m_work.clear();
	for (const fzn_rpc_task_t &t : got) {
		m_work << work{ QString::fromUtf8(t.name), QString::fromUtf8(t.text), QString::fromLatin1(t.by), QString::fromUtf8(t.said),
			        QString::fromUtf8(t.undone), (int)t.state, (qint64)t.since_ms, (qint64)t.next_ms, t.able, t.tried };
		if (t.by[0])
			keys << QString::fromLatin1(t.by);
	}
	if (!keys.isEmpty())
		ask_names(keys);
	std::stable_sort(m_work.begin(), m_work.end(), [](const work &a, const work &b) {
		const bool at = troubled(a.state, a.undone), bt = troubled(b.state, b.undone);

		return at != bt ? at : a.name < b.name;
	});
	const qint64 now = QDateTime::currentMSecsSinceEpoch();
	QStringList next;
	for (const work &w : m_work) {
		next << (w.next_ms ? fzn_due_words(w.next_ms, now, true) : QString());
		shown << w.name + QLatin1Char('\n') + stands(w) + QLatin1Char('\n') + next.last();
	}
	/* THE SAME ROWS ARE LEFT AS THEY STAND (sec 2007), and what is chosen stays so by name. */
	if (shown != m_shown || m_table->rowCount() != m_work.size()) {
		m_filling = true;
		{
			fzn_keep_place place(m_table);

			m_table->setRowCount((int)m_work.size());
			for (int i = 0; i < m_work.size(); i++) {
				const work &w = m_work[i];
				QTableWidgetItem *cells[] = { new QTableWidgetItem(w.name), new QTableWidgetItem(stands(w)),
					                      new QTableWidgetItem(next[i]) };

				for (int c = 0; c < 3; c++) {
					QFont f = cells[c]->font();
					f.setBold(troubled(w.state, w.undone));
					cells[c]->setFont(f);
					cells[c]->setTextAlignment(Qt::AlignLeft | Qt::AlignTop);
					m_table->setItem(i, c, cells[c]);
				}
				cells[0]->setToolTip(fzn_plain_tip(w.name));
			}
		}
		m_shown = shown;
		m_filling = false;
		size_columns();
	}
	/* DROPPED ELSEWHERE, it is chosen no more. */
	if (!chosen())
		m_chosen.clear();
	const bool form = m_pages->currentWidget() == m_form;
	show_chosen(!form);
	if (form && !m_form->text().isEmpty())
		(void)m_form->check();
	m_status->setText(m_work.isEmpty() && !form ? tr("No work is stated yet.") : QString());
	answer.restore();
	return true;
}

static void place_kept(void *ctx, const fzn_rpc_task_place_t *p)
{
	static_cast<QList<fzn_delegated_place> *>(ctx)->append({ QString::fromLatin1(p->host), QString::fromUtf8(p->why),
	                                                         QString::fromUtf8(p->facts), p->place, p->there != 0, p->spent != 0,
	                                                         p->since_ms, p->after_ms });
}

fzn_delegated_plan fzn_delegated_view::ask_plan(const QString &name, const QString &text)
{
	fzn_delegated_plan out;
	char why[1025] = "";
	const QByteArray words = text.toUtf8();
	QStringList keys;

	out.rc = fzn_rpc_task_plan(&m_rpc->c, name.toUtf8().constData(), words.isEmpty() ? nullptr : words.constData(), why,
	                           sizeof why, place_kept, &out.places);
	if (out.rc != FZN_RPC_OK) {
		out.places.clear();
		out.why = QString::fromUtf8(why[0] ? why : fzn_gui_rpc_silent(m_rpc));
		return out;
	}
	for (const fzn_delegated_place &p : out.places)
		keys << p.host;
	if (!keys.isEmpty())
		ask_names(keys);
	return out;
}

/* THE CHOSEN WORK, its plan asked for where `ask` says so; or nothing chosen. */
void fzn_delegated_view::show_chosen(bool ask)
{
	const work *const w = chosen();

	if (w) {
		m_name->setText(w->name);
		m_how->setText(w->next_ms ? tr("%1 Next: %2.")
		                                    .arg(stands(*w), fzn_due_words(w->next_ms, QDateTime::currentMSecsSinceEpoch()))
		                          : stands(*w));
		m_statement->setText(lines(statement_words(w->text)));
		m_plan_head->setText(w->state == FZN_RPC_TASK_DONE || w->state == FZN_RPC_TASK_WRONG || w->state == FZN_RPC_TASK_LATE
		                             ? tr("Who would do it again, in this order")
		                             : tr("Who does it, in this order"));
	}
	if (w && ask) {
		const bool at_it = w->state == FZN_RPC_TASK_WORKING || w->state == FZN_RPC_TASK_CLAIMED;
		const fzn_delegated_plan p = ask_plan(w->name, QString());

		m_plan->setText(p.rc != FZN_RPC_OK ? p.why
		                                   : plan_words(
		                                             p, [this](const QString &key) { return host(key); }, at_it ? w->by : QString(),
		                                             w->state == FZN_RPC_TASK_CLAIMED, !words_of(w->text).value(QStringLiteral("after")).isEmpty()));
	}
	place_parts();
}

/* BESIDE EACH OTHER, or one at a time on a phone. */
void fzn_delegated_view::place_parts()
{
	const bool one = chosen() != nullptr;

	m_detail->setVisible(one);
	m_list_box->setVisible(!m_narrow || !one);
	m_back->setVisible(m_narrow);
	m_form->place(m_narrow);
}

void fzn_delegated_view::select(int row)
{
	if (row >= 0 && row < m_table->rowCount()) {
		m_table->selectRow(row);
		return;
	}
	m_table->setCurrentCell(-1, -1);
	m_table->clearSelection();
	m_chosen.clear();
	show_chosen(false);
}

bool fzn_delegated_view::again()
{
	const QString name = m_chosen;

	if (name.isEmpty())
		return false;
	if (fzn_rpc_task_again(&m_rpc->c, name.toUtf8().constData()) != FZN_RPC_OK) {
		m_status->setText(QString::fromUtf8(fzn_gui_rpc_silent(m_rpc)));
		return false;
	}
	refresh();
	const work *const w = named(name);
	/* ITS OWN TIME STILL TO COME is not passed over by asking again. */
	m_status->setText(w && w->state == FZN_RPC_TASK_WAITING && !w->since_ms
	                          ? tr("%1 is done once %2 has been. Have that one done again.")
	                                    .arg(name, words_of(w->text).value(QStringLiteral("after")).value(0))
	                  : w && w->state == FZN_RPC_TASK_WAITING
	                          ? tr("%1 is not done before its time, %2. Change that to have it done now.")
	                                    .arg(name, fzn_due_words(w->since_ms, QDateTime::currentMSecsSinceEpoch()))
	                          : tr("%1 is to be done again.").arg(name));
	return true;
}

bool fzn_delegated_view::drop()
{
	const QString name = m_chosen;

	if (name.isEmpty())
		return false;
	if (fzn_rpc_task_drop(&m_rpc->c, name.toUtf8().constData()) != FZN_RPC_OK) {
		m_status->setText(QString::fromUtf8(fzn_gui_rpc_silent(m_rpc)));
		return false;
	}
	select(-1);
	refresh();
	m_status->setText(tr("%1 is dropped.").arg(name));
	return true;
}

void fzn_delegated_view::open_form()
{
	fzn_keep_answer::drop(m_status);
	m_pages->setCurrentWidget(m_form);
	QStringList names;
	for (const work &w : m_work)
		names << w.name;
	names.sort();
	m_form->others(names);
	m_form->learn();
}

void fzn_delegated_view::open_new()
{
	/* WHAT WAS TYPED BEFORE is there still, unless it was to change something. */
	if (!m_form->changes.isEmpty())
		m_form->fill(QString(), QString());
	open_form();
	QWidget *lacks = nullptr;
	if (!m_form->check(&lacks) && lacks)
		m_form->go_to(lacks);
}

void fzn_delegated_view::open_change()
{
	const work *const w = chosen();

	if (!w)
		return;
	/* AND AS IT SAYS NOW, sec 2420, where nothing was typed: opened once and left, the form
	 * held what the work said then, and stated that over what was said of it since. */
	if (m_form->changes != w->name || (m_form->was != w->text && m_form->untouched()))
		m_form->fill(w->name, w->text);
	open_form();
	(void)m_form->check();
}

void fzn_delegated_view::close_form()
{
	m_pages->setCurrentIndex(0);
	fzn_keep_answer::drop(m_status);
	if (m_form->typed())
		m_status->setText(tr("Nothing was stated. What you typed is kept for the next time."));
	refresh();
}

bool fzn_delegated_view::check() { return m_form->check(); }

bool fzn_delegated_view::state()
{
	QWidget *lacks = nullptr;
	char why[1025] = "";
	const QString name = m_form->name();

	if (!m_form->check(&lacks)) {
		m_status->setText(lacks ? tr("Not stated: something is still to be said, or put right, where the cursor is now.")
		                        : tr("Not stated: %1").arg(m_form->refused));
		if (lacks)
			m_form->go_to(lacks);
		return false;
	}
	if (fzn_rpc_task_add(&m_rpc->c, name.toUtf8().constData(), m_form->text().toUtf8().constData(), why, sizeof why) != FZN_RPC_OK) {
		m_status->setText(tr("Not stated: %1").arg(QString::fromUtf8(why[0] ? why : fzn_gui_rpc_silent(m_rpc))));
		return false;
	}
	m_form->fill(QString(), QString());
	m_pages->setCurrentIndex(0);
	refresh();
	for (int i = 0; i < m_work.size(); i++)
		if (m_work[i].name == name)
			select(i);
	m_status->setText(tr("%1 is stated.").arg(name));
	return true;
}

QStringList fzn_delegated_view::rows() const
{
	QStringList out;

	for (int i = 0; i < m_table->rowCount(); i++)
		out << m_table->item(i, 0)->text() + QStringLiteral(": ") + m_table->item(i, 1)->text();
	return out;
}

QString fzn_delegated_view::statement() const { return chosen() ? m_statement->text() : QString(); }

QString fzn_delegated_view::plan() const { return chosen() ? m_plan->text() : QString(); }

QString fzn_delegated_view::form_plan() const { return m_form->plan(); }

QString fzn_delegated_view::status() const { return m_status->text(); }

void fzn_delegated_view::set_narrow(bool narrow)
{
	m_narrow_pinned = true;
	lay_narrow(narrow);
}

/* WHEN NEXT GOES WITH HOW IT STANDS, on the chosen work's own page, where there is no room
 * for a column of it. */
void fzn_delegated_view::lay_narrow(bool narrow)
{
	m_narrow = narrow;
	m_table->setColumnHidden(2, narrow);
	place_parts();
	size_columns();
}

/* A NAME WHOLE where that leaves how it stands room, and a third of the list at the most. */
void fzn_delegated_view::size_columns()
{
	int wide = m_table->horizontalHeader()->sectionSizeHint(0);
	QFont strong = m_table->font();

	strong.setBold(true);
	for (const work &w : m_work)
		wide = qMax(wide, QFontMetrics(strong).horizontalAdvance(w.name + QStringLiteral("MM")));
	m_table->setColumnWidth(0, qMin(wide, qMax(m_table->viewport()->width(), 1) / 3));
}

void fzn_delegated_view::resizeEvent(QResizeEvent *event)
{
	QWidget::resizeEvent(event);
	if (!m_narrow_pinned && fzn_phone_layout(event->size().width()) != m_narrow)
		lay_narrow(!m_narrow);
	else
		size_columns();
}
