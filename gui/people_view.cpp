/* The address book as a widget: gui/people_view.h, sec 1646. */
#include "people_view.h"
#include "open_on_tap.h"
#include "plain_label.h"
#include "rpc_ask.h"

#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QVBoxLayout>

/* ENTRIES AT MOST: past it the rest are counted, not shown. */
#define ROWS_MAX 5000u

fzn_people_view::fzn_people_view(fzn_notebook_view_ask_t ask, void *ask_ctx, QWidget *parent)
        : QWidget(parent), m_rpc(new fzn_gui_rpc)
{
	auto *outer = new QVBoxLayout(this);

	fzn_gui_rpc_init(m_rpc, ask, ask_ctx);
	m_filter = new QLineEdit(this);
	m_filter->setPlaceholderText(QStringLiteral("Find a name, an address or a number"));
	m_filter->setAccessibleName(QStringLiteral("Find in the address book"));
	m_list = new QListWidget(this);
	/* A LONG TITLE WRAPS, sec 1650: at a phone's width it ran past the
	 * edge and the list scrolled sideways (fuzzypickles, 2026-12-03). */
	m_list->setWordWrap(true);
	m_list->setAccessibleName(QStringLiteral("Address book"));
	m_status = fzn_plain_label(this);
	m_status->setWordWrap(true);
	outer->addWidget(m_filter);
	outer->addWidget(m_list, 1);
	outer->addWidget(m_status);
	connect(m_filter, &QLineEdit::textChanged, this, [this](const QString &text) { filter(text); });
	/* ONE TAP OPENS A ROW, and a screen reader's choice, sec 1651. */
	fzn_open_on_tap(m_list, [this](int row) { open_row(row); });
}

fzn_people_view::~fzn_people_view()
{
	delete m_rpc;
}

bool fzn_people_view::refresh()
{
	static fzn_rpc_person_row_t found[ROWS_MAX];
	size_t count = 0, total = 0, i;

	m_list->clear();
	if (fzn_rpc_people(&m_rpc->c, found, ROWS_MAX, &count, &total) != FZN_RPC_OK) {
		m_status->setText(QString::fromUtf8(fzn_gui_rpc_silent(m_rpc)));
		return false;
	}
	for (i = 0; i < count; i++) {
		const fzn_rpc_person_row_t &r = found[i];
		QStringList parts;

		parts << (r.name_len ? QString::fromUtf8(r.name, (int)r.name_len) : QStringLiteral("(no name)"));
		if (r.email_len)
			parts << QString::fromUtf8(r.email, (int)r.email_len);
		if (r.phone_len)
			parts << QString::fromUtf8(r.phone, (int)r.phone_len);
		auto *row = new QListWidgetItem(parts.join(QStringLiteral("  ")));
		row->setData(Qt::UserRole, QString::fromLatin1(QByteArray(reinterpret_cast<const char *>(r.id), 32).toHex()));
		m_list->addItem(row);
	}
	m_status->setText(total == 0       ? QStringLiteral("The address book is empty.")
	                  : count < total ? QStringLiteral("%1 of %2 shown.").arg(count).arg(total)
	                                  : QString());
	filter(m_filter->text());
	return true;
}

void fzn_people_view::filter(const QString &text)
{
	int i;

	if (m_filter->text() != text)
		m_filter->setText(text); /* its own signal filters again */
	for (i = 0; i < m_list->count(); i++) {
		QListWidgetItem *item = m_list->item(i);

		item->setHidden(!text.isEmpty() && !item->text().contains(text, Qt::CaseInsensitive));
	}
}

bool fzn_people_view::open_row(int row)
{
	const QListWidgetItem *item = m_list->item(row);
	const QString id = item ? item->data(Qt::UserRole).toString() : QString();

	if (id.isEmpty())
		return false;
	if (m_open)
		m_open(id);
	return true;
}

QStringList fzn_people_view::rows() const
{
	QStringList out;
	int i;

	for (i = 0; i < m_list->count(); i++)
		if (!m_list->item(i)->isHidden())
			out << m_list->item(i)->text();
	return out;
}

QString fzn_people_view::status() const
{
	return m_status->text();
}
