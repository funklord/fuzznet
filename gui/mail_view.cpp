/* The mail as a widget: gui/mail_view.h, sec 1653. */
#include "mail_view.h"
#include "keep_place.h"
#include "answer_near.h"
#include "open_on_tap.h"
#include "plain_label.h"
#include "rpc_ask.h"
#include "let_press.h"
#include "tab_as_read.h"

/* A FINDER'S KEYS INTO ITS LIST, sec 1975. */
#include <qtkit/qtkit_list.h>

#include <QCheckBox>
#include <QDateTime>
#include <QLabel>
#include <QLineEdit>
#include <QHBoxLayout>
#include <QListWidget>
#include <QPushButton>
#include <QScrollBar>
#include <QSet>
#include <QVBoxLayout>

#include <vector>

/* WHETHER A ROW IS READ, beside its id. */
#define READ_ROLE (Qt::UserRole + 1)
/* AND WHETHER IT WAS UNREAD WHEN ASKED, which Unread only keeps to. */
#define ASKED_UNREAD_ROLE (Qt::UserRole + 2)
/* FLAGGED, sec 1698; and the row's words before any mark, shown and said. */
#define FLAG_ROLE (Qt::UserRole + 3)
#define PLAIN_TEXT_ROLE (Qt::UserRole + 4)
#define PLAIN_SAID_ROLE (Qt::UserRole + 5)
/* THE FLAG'S MARK, before the row's date. */
#define FLAG_MARK QStringLiteral("\u2691 ")

fzn_mail_view::fzn_mail_view(fzn_notebook_view_ask_t ask, void *ask_ctx, QWidget *parent)
        : QWidget(parent), m_rpc(new fzn_gui_rpc), m_unread(0), m_shown(0), m_total(0), m_want(FZN_MAIL_VIEW_PAGE)
{
	auto *outer = new QVBoxLayout(this);

	fzn_gui_rpc_init(m_rpc, ask, ask_ctx);
	m_filter = new QLineEdit(this);
	m_filter->setPlaceholderText(QStringLiteral("Find a sender or a subject"));
	m_filter->setAccessibleName(QStringLiteral("Find in the mail"));
	/* IN CONVERSATIONS, sec 1662: each mail before its replies. */
	m_threads = new QCheckBox(QStringLiteral("Conversations"), this);
	m_threads->setAccessibleName(QStringLiteral("Show the mail in conversations"));
	m_list = new QListWidget(this);
	/* A LONG TITLE WRAPS, sec 1650: at a phone's width it ran past the
	 * edge and the list scrolled sideways (fuzzypickles, 2026-12-03); a
	 * subject is the longest title there is. */
	m_list->setWordWrap(true);
	m_list->setAccessibleName(QStringLiteral("Mail"));
	m_status = fzn_plain_label(this);
	m_status->setWordWrap(true);
	/* READ AND UNREAD, sec 1693: the chosen row's mark changed by hand. */
	m_mark = new QPushButton(QStringLiteral("Mark unread"), this);
	m_mark->setEnabled(false);
	/* FLAGGED, sec 1698: the chosen row flagged or not, its note pinned. */
	m_flag = new QPushButton(QStringLiteral("Flag"), this);
	m_flag->setEnabled(false);
	/* THE NEXT PAGE, sec 2016: shown while there is more, for a list a
	 * filter keeps too short to scroll, and for whoever does not scroll. */
	m_more = new QPushButton(QStringLiteral("Show more"), this);
	m_more->hide();
	/* ONLY WHAT IS UNREAD, sec 1695. */
	m_unread_only = new QCheckBox(QStringLiteral("Unread only"), this);
	m_unread_only->setAccessibleName(QStringLiteral("Show only the mail not read"));
	/* TWO ROWS, the choices and the marks, so the view fits a phone's
	 * cover screen of 320 pixels (qtty_render_test): in one row it was 399. */
	auto *bar = new QHBoxLayout;
	bar->addWidget(m_threads);
	bar->addWidget(m_unread_only);
	bar->addStretch(1);
	auto *marks = new QHBoxLayout;
	marks->addWidget(m_mark);
	marks->addWidget(m_flag);
	marks->addStretch(1);
	outer->addWidget(m_filter);
	outer->addLayout(bar);
	outer->addLayout(marks);
	outer->addWidget(m_list, 1);
	outer->addWidget(m_more, 0, Qt::AlignLeft);
	outer->addWidget(m_status);
	connect(m_list, &QListWidget::currentRowChanged, this, [this](int) { current_changed(); });
	connect(m_mark, &QPushButton::clicked, this, [this]() {
		const int row = chosen_row();

		if (row >= 0)
			(void)mark_row(row, row_unread(row));
	});
	connect(m_flag, &QPushButton::clicked, this, [this]() {
		const int row = chosen_row();

		if (row >= 0)
			(void)flag_row(row, !row_flagged(row));
	});
	connect(m_more, &QPushButton::clicked, this, [this]() { (void)more(); });
	/* SCROLLED TO THE END, the next page (sec 2016). */
	connect(m_list->verticalScrollBar(), &QScrollBar::valueChanged, this, [this](int value) {
		if (value > 0 && value == m_list->verticalScrollBar()->maximum() && m_shown < m_total)
			(void)more();
	});
	connect(m_filter, &QLineEdit::textChanged, this, [this](const QString &text) { filter(text); });
	connect(m_threads, &QCheckBox::toggled, this, [this](bool) {
		fzn_keep_answer::drop(m_status);
		/* ANOTHER ORDER, so its own first page. */
		m_want = FZN_MAIL_VIEW_PAGE;
		refresh();
	});
	connect(m_unread_only, &QCheckBox::toggled, this, [this](bool) { filter(m_filter->text()); });
	/* ONE TAP OPENS A ROW, and a screen reader's choice, sec 1651. */
	fzn_open_on_tap(m_list, [this](int row) { open_row(row); });
	qtkit_find_by_keys(m_filter, m_list, [this](const QModelIndex &at) {
		m_list->setCurrentRow(at.row());
		open_row(at.row());
	});
	/* AN ACT's ANSWER UNDER THE ACT, sec 1731. */
	fzn_answer_near(this, m_status);
	fzn_tab_as_read(this);
}

fzn_mail_view::~fzn_mail_view()
{
	delete m_rpc;
}

bool fzn_mail_view::refresh()
{
	/* AS MANY AS WERE SHOWN, sec 2016: a page, and each the person
	 * scrolled to since -- in one request, as sec 2002 made it. */
	std::vector<fzn_rpc_mail_row_t> found(m_want);
	size_t count = 0, total = 0;
	/* THE ANSWER TO THE PERSON's LAST ACT KEPT across a refresh, sec 1733,
	 * as sec 1225 keeps it in the other views. */
	fzn_keep_answer answer(m_status);

	/* THE ROW CHOSEN AND THE SCROLL KEPT across a refresh, sec 1732: a
	 * host refreshes the page shown every poll. By the item's id. */
	qtkit_keep_place kept(m_list, 0, Qt::UserRole);
	const bool threads = m_threads->isChecked();

	if (fzn_rpc_mail_page(&m_rpc->c, threads ? 1 : 0, 0, found.data(), found.size(), &count, &total) != FZN_RPC_OK) {
		m_status->setText(QString::fromUtf8(fzn_gui_rpc_silent(m_rpc)));
		fzn_keep_answer::said(m_status); /* the view's own words, not an answer */
		return false;
	}
	/* NOT ONE SIGNAL OF THE SCROLL while the list is filled again: emptied,
	 * it scrolls to the top, filled, to its end -- which asked a page. */
	const QSignalBlocker quiet(m_list->verticalScrollBar());
	m_list->clear();
	m_unread = 0;
	add_rows(found.data(), count, threads);
	m_total = total;
	/* PAST THE ROWS SHOWN the node counts what is unread. */
	if (m_shown < total && fzn_rpc_mail_unread(&m_rpc->c, &m_unread) != FZN_RPC_OK)
		m_unread = 0;
	say_unread();
	if (total == 0)
		m_status->setText(QStringLiteral("No mail."));
	filter(m_filter->text());
	current_changed();
	answer.restore();
	return true;
}

void fzn_mail_view::add_rows(const fzn_rpc_mail_row_t *found, size_t count, bool threads)
{
	QSet<QString> there;
	size_t i;

	for (int k = 0; k < m_list->count(); k++)
		there.insert(m_list->item(k)->data(Qt::UserRole).toString());
	for (i = 0; i < count; i++) {
		const fzn_rpc_mail_row_t &r = found[i];
		const QString id = QString::fromLatin1(QByteArray(reinterpret_cast<const char *>(r.id), 32).toHex());
		QStringList parts;

		/* ONE ALREADY SHOWN, where mail came between two pages and moved
		 * the rest down: shown once. */
		if (there.contains(id))
			continue;
		there.insert(id);
		parts << (r.date > 0 ? QDateTime::fromSecsSinceEpoch(r.date).toLocalTime().toString(
		                               QStringLiteral("yyyy-MM-dd HH:mm"))
		                     : QStringLiteral("(no date)"));
		parts << (r.from_len ? QString::fromUtf8(r.from, (int)r.from_len) : QStringLiteral("(no sender)"));
		parts << (r.subject_len ? QString::fromUtf8(r.subject, (int)r.subject_len) : QStringLiteral("(no subject)"));
		/* A REPLY INDENTED by how far down it answers, eight levels at
		 * most so a long exchange stays on a phone's screen; and said, an
		 * indent not being read aloud. */
		const int indent = r.depth > 8 ? 8 : r.depth;
		auto *row = new QListWidgetItem;
		row->setData(PLAIN_TEXT_ROLE, QString(indent * 3, QLatin1Char(' ')) + parts.join(QStringLiteral("  ")));
		row->setData(PLAIN_SAID_ROLE, threads && r.depth ? QStringLiteral("Reply, %1 down: %2")
		                                                           .arg(r.depth)
		                                                           .arg(parts.join(QStringLiteral("  ")))
		                                                 : parts.join(QStringLiteral("  ")));
		row->setData(FLAG_ROLE, r.flagged != 0);
		row->setData(Qt::UserRole, id);
		m_list->addItem(row);
		show_row_read(m_list->count() - 1, r.read);
		row->setData(ASKED_UNREAD_ROLE, !r.read);
		if (!r.read)
			m_unread++;
	}
	m_shown = (size_t)m_list->count();
}

bool fzn_mail_view::more()
{
	if (m_shown >= m_total)
		return true;
	std::vector<fzn_rpc_mail_row_t> found(FZN_MAIL_VIEW_PAGE);
	size_t count = 0, total = 0;
	/* THE NODE's COUNT OF WHAT IS UNREAD, asked while some were not shown,
	 * and true of the rows this page adds too. */
	const size_t unread = m_unread;
	const bool threads = m_threads->isChecked();
	fzn_keep_answer answer(m_status);

	if (fzn_rpc_mail_page(&m_rpc->c, threads ? 1 : 0, m_shown, found.data(), found.size(), &count, &total)
	    != FZN_RPC_OK) {
		/* FEWER THERE NOW than were shown: asked again from the first. */
		if (m_rpc->c.answered) {
			m_want = m_shown;
			return refresh();
		}
		m_status->setText(QString::fromUtf8(fzn_gui_rpc_silent(m_rpc)));
		fzn_keep_answer::said(m_status);
		return false;
	}
	/* THE MAIL CHANGED BETWEEN TWO PAGES, in conversations above all,
	 * where one new mail moves a whole conversation: asked again whole, as
	 * many as there are to show now. */
	m_want = m_shown + FZN_MAIL_VIEW_PAGE;
	if (total != m_total || threads)
		return refresh();
	{
		const QSignalBlocker quiet(m_list->verticalScrollBar());
		add_rows(found.data(), count, threads);
	}
	m_unread = unread;
	say_unread();
	filter(m_filter->text());
	current_changed();
	answer.restore();
	return true;
}

void fzn_mail_view::show_row_read(int row, bool read)
{
	QListWidgetItem *item = m_list->item(row);

	if (!item)
		return;
	item->setData(READ_ROLE, read);
	show_row(row);
}

/* BOLD AND SAID: a row not read, sec 1693, and MARKED AND SAID: one
 * flagged, sec 1698. The words read aloud lead with "Unread", "Flagged" or
 * both, as a mail client's list says them; a reply keeps its depth. */
void fzn_mail_view::show_row(int row)
{
	QListWidgetItem *item = m_list->item(row);

	if (!item)
		return;
	const bool read = item->data(READ_ROLE).toBool(), flagged = item->data(FLAG_ROLE).toBool();
	const QString plain = item->data(PLAIN_TEXT_ROLE).toString();
	QString said = item->data(PLAIN_SAID_ROLE).toString();
	QFont font = item->font();

	font.setBold(!read);
	item->setFont(font);
	item->setText(flagged ? FLAG_MARK + plain : plain);
	if (!read && flagged)
		said = QStringLiteral("Unread, flagged: ") + said;
	else if (!read)
		said = QStringLiteral("Unread: ") + said;
	else if (flagged)
		said = QStringLiteral("Flagged: ") + said;
	if (said == plain.trimmed())
		item->setData(Qt::AccessibleTextRole, QVariant());
	else
		item->setData(Qt::AccessibleTextRole, said);
}

bool fzn_mail_view::row_flagged(int row) const
{
	const QListWidgetItem *item = m_list->item(row);

	return item && item->data(FLAG_ROLE).toBool();
}

bool fzn_mail_view::flag_row(int row, bool flagged)
{
	QListWidgetItem *item = m_list->item(row);
	const QByteArray id = item ? QByteArray::fromHex(item->data(Qt::UserRole).toString().toLatin1()) : QByteArray();

	if (id.size() != 32)
		return false;
	if (fzn_rpc_note_set(&m_rpc->c, reinterpret_cast<const uint8_t *>(id.constData()),
	                     flagged ? FZN_RPC_NOTE_SET_PIN : FZN_RPC_NOTE_SET_UNPIN, nullptr, 0)
	    != FZN_RPC_OK) {
		m_status->setText(QString::fromUtf8(fzn_gui_rpc_silent(m_rpc)));
		return false;
	}
	item->setData(FLAG_ROLE, flagged);
	show_row(row);
	if (row == m_list->currentRow())
		current_changed();
	return true;
}

void fzn_mail_view::say_unread()
{
	QStringList line;

	if (m_shown < m_total)
		line << QStringLiteral("%1 of %2 shown.").arg(m_shown).arg(m_total);
	if (m_unread)
		line << QStringLiteral("%1 unread.").arg(m_unread);
	/* A FILTER FINDS IN WHAT IS SHOWN, said so while there is more. */
	if (m_shown < m_total && (!m_filter->text().isEmpty() || m_unread_only->isChecked()))
		line << QStringLiteral("Only those shown are searched: Show more for the rest.");
	m_status->setText(line.join(QLatin1Char(' ')));
	say_more();
	/* THE VIEW's OWN COUNT, not an answer a refresh should keep (sec 1733). */
	fzn_keep_answer::said(m_status);
}

void fzn_mail_view::say_more()
{
	const size_t left = m_total > m_shown ? m_total - m_shown : 0u;
	const size_t next = left < FZN_MAIL_VIEW_PAGE ? left : FZN_MAIL_VIEW_PAGE;

	m_more->setText(QStringLiteral("Show %1 more").arg(next));
	m_more->setAccessibleName(QStringLiteral("Show %1 more mail, of %2 not shown").arg(next).arg(left));
	m_more->setVisible(left > 0);
}

/* THE ROW CHOSEN THAT IS TO BE SEEN, sec 2202: one a filter hides stays the
 * list's current one, and Mark read was for mail nobody saw. It is chosen
 * again as the filter goes. */
int fzn_mail_view::chosen_row() const
{
	const QListWidgetItem *item = m_list->currentItem();

	return item && !item->isHidden() ? m_list->row(item) : -1;
}

void fzn_mail_view::current_changed()
{
	const int row = chosen_row();

	fzn_let_press(m_mark, row >= 0);
	m_mark->setText(row >= 0 && row_unread(row) ? QStringLiteral("Mark read") : QStringLiteral("Mark unread"));
	fzn_let_press(m_flag, row >= 0);
	m_flag->setText(row >= 0 && row_flagged(row) ? QStringLiteral("Unflag") : QStringLiteral("Flag"));
}

bool fzn_mail_view::row_unread(int row) const
{
	const QListWidgetItem *item = m_list->item(row);

	return item && !item->data(READ_ROLE).toBool();
}

bool fzn_mail_view::mark_row(int row, bool read)
{
	QListWidgetItem *item = m_list->item(row);
	const QByteArray hex = item ? item->data(Qt::UserRole).toString().toLatin1() : QByteArray();
	const QByteArray id = QByteArray::fromHex(hex);
	int changed = 0;

	if (id.size() != 32)
		return false;
	if (fzn_rpc_mail_read_set(&m_rpc->c, reinterpret_cast<const uint8_t *>(id.constData()), read ? 1 : 0, &changed)
	    != FZN_RPC_OK) {
		m_status->setText(QString::fromUtf8(fzn_gui_rpc_silent(m_rpc)));
		return false;
	}
	if (row_unread(row) == read) {
		if (read && m_unread)
			m_unread--;
		else if (!read)
			m_unread++;
	}
	show_row_read(row, read);
	say_unread();
	if (row == m_list->currentRow())
		current_changed();
	return true;
}

void fzn_mail_view::filter(const QString &text)
{
	int i;

	if (m_filter->text() != text)
		m_filter->setText(text); /* its own signal filters again */
	for (i = 0; i < m_list->count(); i++) {
		QListWidgetItem *item = m_list->item(i);

		item->setHidden((!text.isEmpty() && !item->text().contains(text, Qt::CaseInsensitive))
		                || (m_unread_only->isChecked() && !item->data(ASKED_UNREAD_ROLE).toBool()));
	}
	current_changed();
	/* WHAT A FILTER SEARCHES, said while there is more (sec 2016). */
	if (m_shown < m_total)
		say_unread();
}

void fzn_mail_view::set_unread_only(bool on)
{
	if (m_unread_only->isChecked() != on)
		m_unread_only->setChecked(on); /* its own signal filters again */
}

void fzn_mail_view::set_threads(bool on)
{
	if (m_threads->isChecked() != on)
		m_threads->setChecked(on); /* its own signal asks again */
	else
		refresh();
}

bool fzn_mail_view::open_row(int row)
{
	const QListWidgetItem *item = m_list->item(row);
	const QString id = item && !item->isHidden() ? item->data(Qt::UserRole).toString() : QString();

	if (id.isEmpty())
		return false;
	/* OPENED IS READ, sec 1693; a mark the node would not take does not
	 * keep the mail shut. */
	if (row_unread(row))
		(void)mark_row(row, true);
	if (m_open)
		m_open(id);
	return true;
}

QStringList fzn_mail_view::rows() const
{
	QStringList out;
	int i;

	for (i = 0; i < m_list->count(); i++)
		if (!m_list->item(i)->isHidden())
			out << m_list->item(i)->text();
	return out;
}

QString fzn_mail_view::status() const
{
	return m_status->text();
}
