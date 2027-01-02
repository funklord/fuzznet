/* What is wrong on the estate's machines: gui/alarms_view.h, sec 1817. */
#include "alarms_view.h"
#include "answer_near.h"
#include <qtkit/qtkit_sheet.h>
#include "count_words.h"
#include "host_names.h"
#include "fill_table.h"
#include "keep_place.h"
#include "long_work.h"
#include "phone_layout.h"
#include "plain_label.h"

#include "rpc_ask.h"
#include "tab_as_read.h"

#include <QDateTime>
#include <QFont>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLocale>
#include <QPushButton>
#include <QTableWidget>
#include <QTimer>
#include <QVBoxLayout>

#include <algorithm>
#include <memory>

fzn_alarms_view::fzn_alarms_view(fzn_notebook_view_ask_t ask, void *ask_ctx, QWidget *parent)
    : QWidget(parent), m_rpc(new fzn_gui_rpc)
{
	fzn_phone_layout_watch(this);
	fzn_gui_rpc_init(m_rpc, ask, ask_ctx);

	m_table = new QTableWidget(0, 3, this);
	m_table->setHorizontalHeaderLabels({ tr("Machine"), tr("What is wrong"), tr("Since") });
	m_table->verticalHeader()->hide();
	m_table->horizontalHeader()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
	m_table->horizontalHeader()->setSectionResizeMode(1, QHeaderView::Stretch);
	m_table->horizontalHeader()->setSectionResizeMode(2, QHeaderView::ResizeToContents);
	m_table->setWordWrap(true);
	m_table->setSelectionBehavior(QAbstractItemView::SelectRows);
	m_table->setSelectionMode(QAbstractItemView::SingleSelection);
	m_table->setEditTriggers(QAbstractItemView::NoEditTriggers);
	m_table->setAccessibleName(tr("What is wrong on the machines"));
	m_seen = new QPushButton(tr("Mark seen"), this);
	m_seen->setToolTip(tr("Quiets it here and on every machine; it still goes only when the problem does"));
	m_refresh = new QPushButton(tr("Refresh"), this);
	m_each = new QPushButton(tr("Each machine"), this);
	m_each->setCheckable(true);
	m_each->setToolTip(tr("Show what is wrong on many machines as a row for each"));
	m_each->hide();
	m_marking = new fzn_long_work(this);
	m_status = fzn_plain_label(this);
	m_status->setWordWrap(true);

	auto *buttons = new QHBoxLayout;
	buttons->addWidget(m_seen);
	buttons->addWidget(m_each);
	buttons->addWidget(m_refresh);
	buttons->addStretch(1);
	auto *col = new QVBoxLayout(this);
	col->addWidget(m_table, 1);
	col->addLayout(buttons);
	col->addWidget(m_status);

	connect(m_table, &QTableWidget::currentCellChanged, [this](int r, int, int, int) {
		select(r);
		if (!m_filling)
			read_alone(r);
	});
	qtkit_choose_by_screen_reader(m_table, nullptr);
	connect(m_seen, &QPushButton::clicked, [this]() { mark_seen(); });
	connect(m_each, &QPushButton::clicked, [this]() { (void)open_chosen(); });
	/* THE WORDS WRAPPED AGAIN as a phone is turned, sec 2355: rows that stand are not filled
	 * again, and kept the height of the other way, their words cut short. */
	auto *wrap = new QTimer(this);
	wrap->setSingleShot(true);
	connect(wrap, &QTimer::timeout, m_table, &QTableWidget::resizeRowsToContents);
	connect(m_table->horizontalHeader(), &QHeaderView::sectionResized, [this, wrap](int column, int, int) {
		if (column == 1 && !m_filling)
			wrap->start(0);
	});
	/* OPENED WHERE IT STANDS too, by a double click or Return. */
	connect(m_table, &QTableWidget::cellActivated, [this](int, int) { (void)open_chosen(); });
	connect(m_refresh, &QPushButton::clicked, [this]() { refresh(); });
	select(-1);
	fzn_answer_near(this, m_status);
	fzn_tab_as_read(this);
}

fzn_alarms_view::~fzn_alarms_view() { delete m_rpc; }

static void gather(void *ctx, const fzn_rpc_alarm_t *a)
{
	static_cast<QList<fzn_rpc_alarm_t> *>(ctx)->append(*a);
}

/* THE MACHINE AN ALARM IS ABOUT, sec 2198: the silent one, not the one that says so. */
static QString about_of(const fzn_rpc_alarm_t &a)
{
	char about[17];

	(void)fzn_rpc_alarm_about(&a, about);
	return QString::fromLatin1(about);
}

/* HOW BAD, in a word: a colour alone says nothing to a screen reader or to a
 * person who cannot tell red from green. */
static QString level_word(const QString &level)
{
	if (level == QLatin1String("critical"))
		return QObject::tr("Critical");
	if (level == QLatin1String("error"))
		return QObject::tr("Error");
	if (level == QLatin1String("warning"))
		return QObject::tr("Warning");
	return QObject::tr("Note");
}

static int level_rank(const QString &level)
{
	return level == QLatin1String("critical") ? 0 : level == QLatin1String("error") ? 1
	                                             : level == QLatin1String("warning") ? 2
	                                                                                 : 3;
}

/* THE MATTER OF AN ALARM, sec 2355: its subject, without the machine it ends with where it is
 * about another than its raiser. */
static QString matter_of(const QString &subject, const QString &about)
{
	return !about.isEmpty() && subject.endsWith(QLatin1Char('.') + about) ? subject.left(subject.size() - about.size() - 1)
	                                                                      : subject;
}

/* THE WORDS OF A MATTER ON MANY: its worst one's, and that the others say much the same. */
static QString and_the_like(const QString &text, int machines, bool alike)
{
	return alike ? text : QObject::tr("%1, and the like on %2 more").arg(text).arg(machines - 1);
}

/* THE ROWS TO SHOW, sec 2355: one disk filling on 200 machines was 200 rows, and what was wrong
 * beside it was on none of the first screens. */
QList<fzn_alarms_view::row> fzn_alarms_view::folded() const
{
	QHash<QString, QSet<QString>> on;
	QList<row> out;
	QSet<QString> head;

	for (const row &r : m_all)
		on[r.matter].insert(r.about);
	for (const row &r : m_all) { /* unseen first, the worst first: the first of a matter says it */
		const int machines = (int)on[r.matter].size();

		if (machines <= FZN_ALARMS_FOLD_PAST) {
			out.append(r);
			continue;
		}
		if (head.contains(r.matter))
			continue;
		row h = r;
		bool alike = true;
		for (const row &o : m_all)
			if (o.matter == r.matter) {
				alike = alike && o.text == r.text;
				h.since_s = qMin(h.since_s, o.since_s);
			}
		h.key.clear();
		h.by.clear();
		h.about.clear();
		h.subject = r.matter;
		h.host = tr("%1 machines").arg(machines);
		h.text = and_the_like(r.text, machines, alike);
		h.machines = machines;
		head.insert(r.matter);
		out.append(h);
		for (const row &o : m_all)
			if (m_open.contains(r.matter) && o.matter == r.matter) {
				out.append(o);
				out.last().under = true;
			}
	}
	return out;
}

bool fzn_alarms_view::refresh()
{
	QList<fzn_rpc_alarm_t> got;
	fzn_keep_answer answer(m_status);

	if (fzn_rpc_alarm_list(&m_rpc->c, gather, &got) != FZN_RPC_OK) {
		m_status->setText(QString::fromUtf8(fzn_gui_rpc_silent(m_rpc)));
		fzn_keep_answer::said(m_status);
		return m_rpc->c.answered;
	}
	QSet<QString> keys;
	for (const fzn_rpc_alarm_t &a : got)
		keys << QString::fromLatin1(a.host) << about_of(a);
	/* NAMES KEPT, sec 2007: asked again for a machine not asked of before,
	 * or once they are NAMES_KEPT_S old -- a name changes seldom, and asking
	 * every refresh cost a request a contact where one machine went unnamed. */
	static const qint64 NAMES_KEPT_S = 300;
	const qint64 now = QDateTime::currentSecsSinceEpoch();
	if (!m_named_for.contains(keys) || now - m_named_at >= NAMES_KEPT_S || now < m_named_at) {
		m_names = fzn_host_names(&m_rpc->c, QStringList(keys.begin(), keys.end()));
		m_named_for = keys;
		m_named_at = now;
	}
	QList<row> rows;
	for (const fzn_rpc_alarm_t &a : got)
		rows.append({ QString::fromLatin1(a.host), fzn_host_named(m_names, about_of(a)),
		              about_of(a) == QString::fromLatin1(a.host) ? QString() : fzn_host_named(m_names, QString::fromLatin1(a.host)),
		              QString::fromUtf8(a.subject),
		              QString::fromUtf8(a.level), QString::fromUtf8(a.text), about_of(a),
		              (qint64)a.since_s, a.seen != 0, matter_of(QString::fromUtf8(a.subject), about_of(a)) });
	/* UNSEEN FIRST, then the worst, then the oldest: what needs a person on top. */
	std::stable_sort(rows.begin(), rows.end(), [](const row &x, const row &y) {
		if (x.seen != y.seen)
			return !x.seen;
		if (level_rank(x.level) != level_rank(y.level))
			return level_rank(x.level) < level_rank(y.level);
		return x.since_s < y.since_s;
	});
	m_all = rows;
	show_rows();
	return true;
}

/* WHAT STANDS, shown: folded, and each row as it is. */
void fzn_alarms_view::show_rows()
{
	const QList<row> rows = folded();

	/* THE SAME ROWS ARE LEFT AS THEY STAND, sec 2007: made again and
	 * measured for their heights at every refresh, 200 held the window. */
	if (rows == m_rows && m_table->rowCount() == (int)m_rows.size()) {
		said_rows();
		return;
	}
	m_rows = rows;
	m_filling = true;
	/* THE ALARM CHOSEN KEPT BY ITS RAISER's KEY AND SUBJECT, sec 2025: kept
	 * by the machine's name, a refill chose that machine's first alarm,
	 * and Mark seen marked it. One gone leaves nothing chosen. */
	fzn_keep_place place(m_table, 0, Qt::UserRole);
	fzn_table_still still(m_table->horizontalHeader());
	m_table->setRowCount((int)m_rows.size());
	for (int i = 0; i < m_rows.size(); i++) {
		const row &r = m_rows[i];
		const QDateTime since = QDateTime::fromSecsSinceEpoch(r.since_s);
		auto *machine = new QTableWidgetItem(r.under ? QStringLiteral("    ") + r.host : r.host);
		auto *what = new QTableWidgetItem(tr("%1: %2").arg(level_word(r.level), r.text));
		auto *when = new QTableWidgetItem(QLocale().toString(since, QLocale::ShortFormat));
		what->setToolTip(r.by.isEmpty() ? r.subject : tr("%1, found by %2").arg(r.subject, r.by));
		if (!r.seen) {
			QFont bold = what->font();
			bold.setBold(true);
			machine->setFont(bold);
			what->setFont(bold);
			when->setFont(bold);
		}
		machine->setData(Qt::UserRole, r.key + QLatin1Char('\n') + r.subject);
		m_table->setItem(i, 0, machine);
		m_table->setItem(i, 1, what);
		m_table->setItem(i, 2, when);
	}
	still.go();
	m_table->resizeRowsToContents();
	place.restore();
	m_filling = false;
	said_rows();
	select(m_table->currentRow());
}

bool fzn_alarms_view::open_chosen()
{
	const int r = m_table->currentRow();

	if (r < 0 || r >= m_rows.size() || (!m_rows[r].machines && !m_rows[r].under)) {
		select(r); /* the button as the row is */
		return false;
	}
	const QString matter = m_rows[r].matter;
	if (!m_open.remove(matter))
		m_open.insert(matter);
	show_rows();
	/* THE MATTER'S OWN ROW CHOSEN, whichever of its machines' was. */
	for (int i = 0; i < m_rows.size(); i++)
		if (m_rows[i].machines && m_rows[i].matter == matter) {
			select(i);
			m_table->scrollToItem(m_table->item(i, 0));
		}
	return true;
}

bool fzn_alarms_view::marking() const { return m_marking->running(); }

/* THE STATUS LINE, of the rows on screen. */
void fzn_alarms_view::said_rows()
{
	const int n_unseen = unseen();
	QSet<QString> on;
	int n = 0;

	for (const row &r : m_all)
		if (!n_unseen || !r.seen)
			on.insert(r.about);
	for (const row &r : m_rows)
		n += r.under ? 0 : 1;
	/* HOW MANY MACHINES, where one of them is on many (sec 2355). */
	const QString where = m_all.size() > n ? tr(", on %1").arg(fzn_count_words(on.size(), "machine", "machines")) : QString();
	if (m_rows.isEmpty())
		m_status->setText(tr("Nothing is wrong."));
	else if (n_unseen)
		m_status->setText(tr("%1 not yet seen%2. Each goes by itself once its machine finds the problem gone.")
		                          .arg(fzn_count_words(n_unseen, "alarm", "alarms"), where));
	else
		m_status->setText(tr("%1, all seen%2. Each goes by itself once its machine finds the problem gone.")
		                          .arg(fzn_count_words(n, "alarm", "alarms"), where));
	const int r = m_table->currentRow();
	if (r >= 0 && r < m_rows.size() && !m_alone.isEmpty() && m_rows[r].about == m_alone_on)
		m_status->setText(m_status->text() + QLatin1Char(' ') + m_alone);
	fzn_keep_answer::said(m_status);
}

/* WHAT WOULD GO WITH THE MACHINE, sec 2215: said of one that is critical or in error, a disk that
 * fails first of all, while there is still time. A node that cannot say adds nothing. */
void fzn_alarms_view::read_alone(int row)
{
	const bool said = !m_alone.isEmpty();

	m_alone_on.clear();
	m_alone.clear();
	if (row >= 0 && row < m_rows.size() && !m_rows[row].machines && level_rank(m_rows[row].level) < 2) {
		const QByteArray host = QByteArray::fromHex(m_rows[row].about.toLatin1()).leftJustified(32, '\0', true);
		const size_t files = fzn_rpc_library_sole_of(&m_rpc->c, (const uint8_t *)host.constData());

		m_alone_on = m_rows[row].about;
		if (files)
			m_alone = tr("%1 alone has %2 of your library: get them on another device while it can still give them.")
			                  .arg(m_rows[row].host, fzn_count_words((long long)files, "file", "files"));
	}
	if (said || !m_alone.isEmpty())
		said_rows();
}

void fzn_alarms_view::select(int row)
{
	if (row >= 0 && row < m_table->rowCount() && m_table->currentRow() != row)
		m_table->setCurrentCell(row, 0);
	/* ONE ACT, so disabled rather than hidden (sec 1811). */
	m_seen->setEnabled(row >= 0 && row < m_rows.size() && !m_rows[row].seen && !marking());
	bool many = false;
	for (const auto &r : m_rows)
		many = many || r.machines;
	const bool of_many = row >= 0 && row < m_rows.size() && (m_rows[row].machines || m_rows[row].under);
	m_each->setVisible(many);
	m_each->setEnabled(of_many);
	m_each->setChecked(of_many && m_open.contains(m_rows[row].matter));
}

bool fzn_alarms_view::mark_seen()
{
	const int r = m_table->currentRow();
	if (r < 0 || r >= m_rows.size() || m_rows[r].seen || marking())
		return false;
	if (m_rows[r].machines)
		return mark_all_seen(m_rows[r].matter);
	/* THE RAISER'S KEY, not its name: the name is for the person. */
	const QByteArray host = m_rows[r].key.toLatin1(), subject = m_rows[r].subject.toUtf8();
	const QString what = m_rows[r].text;
	if (fzn_rpc_alarm_seen(&m_rpc->c, host.constData(), subject.constData()) != FZN_RPC_OK) {
		const QString why = QString::fromUtf8(fzn_gui_rpc_silent(m_rpc));
		refresh();
		m_status->setText(tr("Not marked seen: %1").arg(why));
		return false;
	}
	refresh();
	m_status->setText(tr("Marked seen: %1. It still goes only when its machine finds the problem gone.").arg(what));
	return true;
}

/* A MATTER SEEN ON EVERY MACHINE OF IT, sec 2355: an alarm a step, the window free between them.
 * One refused is passed by -- its machine may have found the problem gone meanwhile -- and counted;
 * a node that does not answer ends it, said with how far it came. */
bool fzn_alarms_view::mark_all_seen(const QString &matter)
{
	struct todo {
		QList<row> left;
		int all = 0, marked = 0;
		QString why;
	};
	auto t = std::make_shared<todo>();

	for (const row &r : m_all)
		if (r.matter == matter && !r.seen)
			t->left.append(r);
	t->all = (int)t->left.size();
	const bool begun = m_marking->start([this, t]() -> int {
		const row r = t->left.takeFirst();
		const int rc = fzn_rpc_alarm_seen(&m_rpc->c, r.key.toLatin1().constData(), r.subject.toUtf8().constData());
		const bool silent = rc == FZN_RPC_ERR_SEND_FAILED || rc == FZN_RPC_ERR_TIMEOUT;
		QString said;

		if (rc == FZN_RPC_OK)
			t->marked++;
		else
			t->why = QString::fromUtf8(fzn_gui_rpc_silent(m_rpc));
		if (!silent && !t->left.isEmpty()) {
			m_status->setText(tr("Marking seen: %1 of %2.").arg(t->all - (int)t->left.size()).arg(t->all));
			return FZN_WORK_MORE;
		}
		if (t->why.isEmpty())
			said = tr("Marked seen on %1. It still goes only where each finds the problem gone.")
			               .arg(fzn_count_words(t->all, "machine", "machines"));
		else if (silent)
			said = tr("Marked seen on %1 of %2, then not: %3").arg(t->marked).arg(t->all).arg(t->why);
		else
			said = tr("Marked seen on %1 of %2. Not on the others: %3").arg(t->marked).arg(t->all).arg(t->why);
		/* THE LAST STEP'S OWN TURN ENDED FIRST, so that the button is offered as it is. */
		QTimer::singleShot(0, this, [this, said]() {
			refresh();
			select(m_table->currentRow());
			m_status->setText(said);
		});
		return FZN_WORK_DONE;
	});
	select(m_table->currentRow());
	return begun;
}

QStringList fzn_alarms_view::rows() const
{
	QStringList out;
	for (const row &r : m_rows)
		out.append(QStringLiteral("%1: %2: %3%4").arg(r.host, level_word(r.level), r.text,
		                                                r.seen ? QStringLiteral(" (seen)") : QString()));
	return out;
}

int fzn_alarms_view::unseen() const
{
	int n = 0;
	for (const row &r : m_rows)
		n += r.seen || r.under ? 0 : 1;
	return n;
}

void fzn_alarms_view::answer_binary(int (*answer)(void *ctx, const uint8_t *msg, size_t len, uint8_t *reply, size_t reply_cap,
                                                  size_t *reply_len),
                                    void *ctx)
{
	m_rpc->c.binary_answer = answer;
	m_rpc->c.binary_ctx = ctx;
}

QString fzn_alarms_view::status() const { return m_status->text(); }

QString fzn_alarms_notice(fzn_notebook_view_ask_t ask, void *ask_ctx)
{
	QString text;

	(void)fzn_alarms_notice_read(ask, ask_ctx, &text);
	return text;
}

bool fzn_alarms_notice_read(fzn_notebook_view_ask_t ask, void *ask_ctx, QString *text)
{
	fzn_gui_rpc rpc;
	QList<fzn_rpc_alarm_t> got, unseen;

	text->clear();
	fzn_gui_rpc_init(&rpc, ask, ask_ctx);
	if (fzn_rpc_alarm_list(&rpc.c, gather, &got) != FZN_RPC_OK)
		return rpc.c.answered;
	for (const fzn_rpc_alarm_t &a : got)
		if (!a.seen)
			unseen.append(a);
	if (unseen.isEmpty())
		return true;
	std::stable_sort(unseen.begin(), unseen.end(), [](const fzn_rpc_alarm_t &x, const fzn_rpc_alarm_t &y) {
		return level_rank(QString::fromLatin1(x.level)) < level_rank(QString::fromLatin1(y.level));
	});
	const QHash<QString, QString> names = fzn_host_names(&rpc.c, { about_of(unseen[0]) });
	const QString worst = QObject::tr("%1: %2: %3")
	                              .arg(fzn_host_named(names, about_of(unseen[0])),
	                                   level_word(QString::fromLatin1(unseen[0].level)),
	                                   QString::fromUtf8(unseen[0].text));
	/* A MATTER ON MANY MACHINES IS ONE, sec 2355, as the view has it. */
	QHash<QString, QSet<QString>> on;
	QSet<QString> all;
	int n = 0;
	for (const fzn_rpc_alarm_t &a : unseen) {
		on[matter_of(QString::fromUtf8(a.subject), about_of(a))].insert(about_of(a));
		all.insert(about_of(a));
	}
	for (const fzn_rpc_alarm_t &a : unseen)
		n += on[matter_of(QString::fromUtf8(a.subject), about_of(a))].size() > FZN_ALARMS_FOLD_PAST ? 0 : 1;
	const int alone = n;
	for (const QSet<QString> &machines : on)
		n += machines.size() > FZN_ALARMS_FOLD_PAST ? 1 : 0;
	*text = unseen.size() == 1 ? worst
	        : n > alone        ? QObject::tr("%1 not yet seen, on %2; the worst on %3")
	                                     .arg(fzn_count_words(n, "alarm", "alarms"), fzn_count_words(all.size(), "machine", "machines"), worst)
	                           : QObject::tr("%1 not yet seen; the worst on %2")
	                                     .arg(fzn_count_words(unseen.size(), "alarm", "alarms"), worst);
	return true;
}
