/* The mail as a widget: gui/mail_view.h, sec 1653. */
#include "mail_view.h"
#include "open_on_tap.h"
#include "plain_label.h"
#include "rpc_ask.h"

#include <QCheckBox>
#include <QDateTime>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QVBoxLayout>

/* MAIL AT MOST: past it the rest are counted, not shown. */
#define ROWS_MAX 5000u

fzn_mail_view::fzn_mail_view(fzn_notebook_view_ask_t ask, void *ask_ctx, QWidget *parent)
        : QWidget(parent), m_rpc(new fzn_gui_rpc)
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
	outer->addWidget(m_filter);
	outer->addWidget(m_threads);
	outer->addWidget(m_list, 1);
	outer->addWidget(m_status);
	connect(m_filter, &QLineEdit::textChanged, this, [this](const QString &text) { filter(text); });
	connect(m_threads, &QCheckBox::toggled, this, [this](bool) { refresh(); });
	/* ONE TAP OPENS A ROW, and a screen reader's choice, sec 1651. */
	fzn_open_on_tap(m_list, [this](int row) { open_row(row); });
}

fzn_mail_view::~fzn_mail_view()
{
	delete m_rpc;
}

bool fzn_mail_view::refresh()
{
	static fzn_rpc_mail_row_t found[ROWS_MAX];
	size_t count = 0, total = 0, i;

	m_list->clear();
	const bool threads = m_threads->isChecked();

	if ((threads ? fzn_rpc_mail_threads(&m_rpc->c, found, ROWS_MAX, &count, &total)
	             : fzn_rpc_mail(&m_rpc->c, found, ROWS_MAX, &count, &total))
	    != FZN_RPC_OK) {
		m_status->setText(QString::fromUtf8(fzn_gui_rpc_silent(m_rpc)));
		return false;
	}
	for (i = 0; i < count; i++) {
		const fzn_rpc_mail_row_t &r = found[i];
		QStringList parts;

		parts << (r.date > 0 ? QDateTime::fromSecsSinceEpoch(r.date).toLocalTime().toString(
		                               QStringLiteral("yyyy-MM-dd HH:mm"))
		                     : QStringLiteral("(no date)"));
		parts << (r.from_len ? QString::fromUtf8(r.from, (int)r.from_len) : QStringLiteral("(no sender)"));
		parts << (r.subject_len ? QString::fromUtf8(r.subject, (int)r.subject_len) : QStringLiteral("(no subject)"));
		/* A REPLY INDENTED by how far down it answers, eight levels at
		 * most so a long exchange stays on a phone's screen; and said, an
		 * indent not being read aloud. */
		const int indent = r.depth > 8 ? 8 : r.depth;
		auto *row = new QListWidgetItem(QString(indent * 3, QLatin1Char(' ')) + parts.join(QStringLiteral("  ")));
		if (threads && r.depth)
			row->setData(Qt::AccessibleTextRole, QStringLiteral("Reply, %1 down: %2")
			                                             .arg(r.depth)
			                                             .arg(parts.join(QStringLiteral("  "))));
		row->setData(Qt::UserRole, QString::fromLatin1(QByteArray(reinterpret_cast<const char *>(r.id), 32).toHex()));
		m_list->addItem(row);
	}
	m_status->setText(total == 0       ? QStringLiteral("No mail.")
	                  : count < total ? QStringLiteral("%1 of %2 shown.").arg(count).arg(total)
	                                  : QString());
	filter(m_filter->text());
	return true;
}

void fzn_mail_view::filter(const QString &text)
{
	int i;

	if (m_filter->text() != text)
		m_filter->setText(text); /* its own signal filters again */
	for (i = 0; i < m_list->count(); i++) {
		QListWidgetItem *item = m_list->item(i);

		item->setHidden(!text.isEmpty() && !item->text().contains(text, Qt::CaseInsensitive));
	}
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
	const QString id = item ? item->data(Qt::UserRole).toString() : QString();

	if (id.isEmpty())
		return false;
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
