/* The address book as a widget: gui/people_view.h, sec 1646. */
#include "people_view.h"
#include "own_way.h"
#include "keep_place.h"
#include "answer_near.h"
#include "open_on_tap.h"
#include "plain_label.h"
#include "rpc_ask.h"
#include "tab_as_read.h"

/* A FINDER'S KEYS INTO ITS LIST, sec 1975. */
#include <qtkit/qtkit_list.h>

#include <QLabel>
#include <QHash>
#include <QLineEdit>
#include <QListWidget>
#include <QPushButton>
#include <QVBoxLayout>

/* ENTRIES AT MOST: past it the rest are counted, not shown. */
#define ROWS_MAX 5000u

/* WHAT A ROW HOLDS beside its note's id (Qt::UserRole): its name as the
 * node gave it, empty for none. */
#define ROLE_NAME (Qt::UserRole + 1)

/* A NAME AS DUPLICATES ARE TOLD BY, sec 1687: any case, any spacing. */
static QString name_key(const QString &name)
{
	return name.simplified().toCaseFolded();
}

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
	m_merge = new QPushButton(QStringLiteral("Merge duplicates"), this);
	m_merge->setObjectName(QStringLiteral("merge_duplicates"));
	m_merge->setEnabled(false);
	m_status = fzn_plain_label(this);
	m_status->setWordWrap(true);
	outer->addWidget(m_filter);
	outer->addWidget(m_list, 1);
	outer->addWidget(m_merge, 0, Qt::AlignLeft);
	outer->addWidget(m_status);
	connect(m_merge, &QPushButton::clicked, this, [this]() { merge_duplicates(); });
	connect(m_filter, &QLineEdit::textChanged, this, [this](const QString &text) { filter(text); });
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

fzn_people_view::~fzn_people_view()
{
	delete m_rpc;
}

bool fzn_people_view::refresh()
{
	static fzn_rpc_person_row_t found[ROWS_MAX];
	QHash<QString, int> seen;
	size_t count = 0, total = 0, i;
	int duplicates = 0;
	/* THE ANSWER TO THE PERSON's LAST ACT KEPT across a refresh, sec 1733,
	 * as sec 1225 keeps it in the other views. */
	fzn_keep_answer answer(m_status);

	/* THE ROW CHOSEN AND THE SCROLL KEPT across a refresh, sec 1732: a
	 * host refreshes the page shown every poll. By the item's id. */
	qtkit_keep_place kept(m_list, 0, Qt::UserRole);
	m_list->clear();
	m_merge->setEnabled(false);
	if (fzn_rpc_people(&m_rpc->c, found, ROWS_MAX, &count, &total) != FZN_RPC_OK) {
		m_status->setText(QString::fromUtf8(fzn_gui_rpc_silent(m_rpc)));
		fzn_keep_answer::said(m_status); /* the view's own words, not an answer */
		return false;
	}
	for (i = 0; i < count; i++) {
		const fzn_rpc_person_row_t &r = found[i];
		QStringList parts;

		parts << (r.name_len ? fzn_own_way(QString::fromUtf8(r.name, (int)r.name_len)) : QStringLiteral("(no name)"));
		if (r.email_len)
			parts << QString::fromUtf8(r.email, (int)r.email_len);
		if (r.phone_len)
			parts << QString::fromUtf8(r.phone, (int)r.phone_len);
		auto *row = new QListWidgetItem(parts.join(QStringLiteral("  ")));
		row->setData(Qt::UserRole, QString::fromLatin1(QByteArray(reinterpret_cast<const char *>(r.id), 32).toHex()));
		row->setData(ROLE_NAME, r.name_len ? QString::fromUtf8(r.name, (int)r.name_len) : QString());
		if (r.name_len && seen[name_key(row->data(ROLE_NAME).toString())]++)
			duplicates++;
		m_list->addItem(row);
	}
	m_merge->setText(duplicates ? QStringLiteral("Merge %1 duplicate%2").arg(duplicates).arg(duplicates == 1 ? "" : "s")
	                            : QStringLiteral("Merge duplicates"));
	m_merge->setEnabled(duplicates > 0);
	m_status->setText(total == 0       ? QStringLiteral("The address book is empty.")
	                  : count < total ? QStringLiteral("%1 of %2 shown.").arg(count).arg(total)
	                                  : QString());
	filter(m_filter->text());
	answer.restore();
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

/* A NAME WRITTEN WITH CARE, sec 1687: not all capitals, as a second
 * phone's card often is (fuzzypickles, 2026-12-05). */
static bool cased(const QString &name)
{
	return name != name.toUpper();
}

int fzn_people_view::merge_duplicates()
{
	QHash<QString, int> keeper;
	QStringList names;
	QString why, whom;
	int merged = 0, refused = 0, i;

	/* EACH NAME's KEEPER FIRST: its first row whose name is not all
	 * capitals, else its first. */
	for (i = 0; i < m_list->count(); i++) {
		const QString name = m_list->item(i)->data(ROLE_NAME).toString();
		const QString key = name_key(name);

		if (name.isEmpty())
			continue;
		if (!keeper.contains(key)
		    || (cased(name) && !cased(m_list->item(keeper.value(key))->data(ROLE_NAME).toString())))
			keeper.insert(key, i);
	}
	for (i = 0; i < m_list->count(); i++) {
		const QListWidgetItem *item = m_list->item(i);
		const QString name = item->data(ROLE_NAME).toString();
		const QString key = name_key(name);
		const QListWidgetItem *kept;
		QByteArray keep, other;

		if (name.isEmpty() || keeper.value(key) == i)
			continue;
		kept = m_list->item(keeper.value(key));
		keep = QByteArray::fromHex(kept->data(Qt::UserRole).toString().toLatin1());
		other = QByteArray::fromHex(item->data(Qt::UserRole).toString().toLatin1());
		if (keep.size() != 32 || other.size() != 32)
			continue;
		if (fzn_rpc_person_merge(&m_rpc->c, reinterpret_cast<const uint8_t *>(keep.constData()),
		                         reinterpret_cast<const uint8_t *>(other.constData()))
		    != FZN_RPC_OK) {
			/* REFUSED OF THESE TWO, sec 2420, and the rest are merged: it ended at the
			 * first, and at the same one at every press. */
			refused++;
			if (why.isEmpty()) {
				why = QString::fromUtf8(fzn_gui_rpc_silent(m_rpc));
				whom = kept->data(ROLE_NAME).toString();
			}
			if (fzn_gui_rpc_unanswered(m_rpc))
				break;
			continue;
		}
		merged++;
		/* SAID BY THE NAME KEPT, once however many joined it. */
		if (!names.contains(kept->data(ROLE_NAME).toString()))
			names << kept->data(ROLE_NAME).toString();
	}
	refresh();
	if (refused)
		m_status->setText(!merged ? QStringLiteral("Not merged: %1").arg(why)
		                          : tr("%1 merged: %2. %3 not merged, %4 the first of them: %5")
		                                    .arg(merged)
		                                    .arg(fzn_own_ways(names).join(QStringLiteral(", ")))
		                                    .arg(refused)
		                                    .arg(fzn_own_way(whom), why));
	else if (merged)
		m_status->setText(QStringLiteral("Merged %1 duplicate%2: %3.")
		                          .arg(merged)
		                          .arg(merged == 1 ? "" : "s")
		                          .arg(fzn_own_ways(names).join(QStringLiteral(", "))));
	return merged || !refused ? merged : -1;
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
