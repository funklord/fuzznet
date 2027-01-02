/* The named objects as a widget: gui/objects_view.h, sec 1102. */
#include "objects_view.h"
#include "answer_near.h"
#include "phone_layout.h"
#include "plain_label.h"
#include <qtkit/qtkit_sheet.h>
#include "combo.h"
#include "fill_table.h"
#include "keep_place.h"

#include "rpc_ask.h"
#include "tab_as_read.h"

#include <QComboBox>
#include <QDateTime>
#include <QFormLayout>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QLocale>
#include <QPushButton>
#include <QResizeEvent>
#include <QTableWidget>
#include <QVBoxLayout>

#include <stdlib.h>
#include <string.h>

fzn_objects_view::fzn_objects_view(fzn_notebook_view_ask_t ask, void *ask_ctx, QWidget *parent)
    : QWidget(parent), m_rpc(new fzn_gui_rpc)
{
	/* TOLD WHEN A HOST PINS THE LAYOUT, as every view is (sec 1580). */
	fzn_phone_layout_watch(this);
	fzn_gui_rpc_init(m_rpc, ask, ask_ctx);

	m_table = new QTableWidget(0, 4, this);
	m_table->setHorizontalHeaderLabels({ tr("Object"), tr("Value"), tr("Set by"), tr("Allows") });
	m_table->horizontalHeader()->setStretchLastSection(true);
	/* NO ROW NUMBERS, which say nothing and take a phone's room (sec 1705). */
	m_table->verticalHeader()->hide();
	/* EVERY COLUMN BUT THE LAST WHOLE: a short key was cut to
	 * "b0b000000..." at its default width with the row's room free
	 * (sec 1705's pass); the last takes the rest. */
	for (int c = 0; c < 3; c++)
		m_table->horizontalHeader()->setSectionResizeMode(c, QHeaderView::ResizeToContents);
	m_table->setSelectionBehavior(QAbstractItemView::SelectRows);
	m_table->setSelectionMode(QAbstractItemView::SingleSelection);
	m_table->setEditTriggers(QAbstractItemView::NoEditTriggers);
	m_value = new fzn_combo_box(this);
	m_set = new QPushButton(tr("Set"), this);
	m_refresh = new QPushButton(tr("Refresh"), this);
	m_status = fzn_plain_label(this);
	m_status->setWordWrap(true);
	m_new_name = new QLineEdit(this);
	m_new_name->setPlaceholderText(tr("e.g. living_room_lamp"));
	m_new_words = new QLineEdit(this);
	m_new_words->setPlaceholderText(tr("e.g. on off -- empty for any value"));
	m_add = new QPushButton(tr("Add"), this);
	m_remove = new QPushButton(tr("Remove"), this);

	/* NAMED FOR A SCREEN READER, a placeholder not being a name, and in
	 * shorter rows, sec 1120: the view was 352 px, past a folding phone's
	 * 320 px cover screen. */
	m_table->setAccessibleName(tr("Objects"));
	m_value->setAccessibleName(tr("The chosen object's new value"));
	m_new_name->setAccessibleName(tr("New object's name"));
	m_new_words->setAccessibleName(tr("The values a new object may take"));
	auto *row = new QHBoxLayout;
	row->addWidget(m_value, 1);
	row->addWidget(m_set);
	auto *more = new QHBoxLayout;
	more->addWidget(m_remove);
	more->addWidget(m_refresh);
	more->addStretch(1);
	/* LABELLED ROWS, sec 1808: the words field said what it was for only
	 * in its placeholder, gone once anything was typed -- "on off" under a
	 * name field read as nothing in particular. */
	auto *adding = new QFormLayout;
	adding->addRow(tr("New object"), m_new_name);
	auto *values = new QHBoxLayout;
	values->addWidget(m_new_words, 1);
	values->addWidget(m_add);
	adding->addRow(tr("May be"), values);
	auto *col = new QVBoxLayout(this);
	col->addWidget(m_table, 1);
	col->addLayout(row);
	col->addLayout(more);
	col->addLayout(adding);
	col->addWidget(m_status);

	connect(m_table, &QTableWidget::currentCellChanged,
	        [this](int r, int, int, int) { select(r); });
	/* A SCREEN READER CHOOSES TOO, sec 1423: its double tap only selects. */
	qtkit_choose_by_screen_reader(m_table, nullptr);
	connect(m_set, &QPushButton::clicked, [this]() { set(); });
	connect(m_refresh, &QPushButton::clicked, [this]() { refresh(); });
	connect(m_add, &QPushButton::clicked, [this]() { add(); });
	/* REMOVING ASKED BY PRESSING AGAIN (sec 1720): it goes from every host
	 * of the estate, its value with it, so the first press says so. */
	connect(m_remove, &QPushButton::clicked, [this]() {
		const int row = m_table->currentRow();
		if (row < 0 || !m_table->item(row, 0))
			return;
		const QString name = m_table->item(row, 0)->text();
		if (m_again.confirmed(name))
			remove();
		else
			m_status->setText(tr("Press Remove again to remove %1 from every host; its value goes with it.")
			                          .arg(name));
	});
	select(-1);
	/* AN ACT's ANSWER UNDER THE ACT, sec 1731. */
	fzn_answer_near(this, m_status);
	fzn_tab_as_read(this);
}

fzn_objects_view::~fzn_objects_view() { delete m_rpc; }

bool fzn_objects_view::refresh()
{
	fzn_rpc_object_list_resp_t list;
	fzn_keep_answer answer(m_status);

	/* WHO SET IT, BY NAME (sec 1722), asked before the list so the list's
	 * own refusal is what the status line says: this device's key once,
	 * the estate's devices each refresh. */
	if (m_self.isEmpty()) {
		const char *rest = nullptr;
		size_t rest_len = 0;
		if (fzn_rpc_node(&m_rpc->c, "get", "identity", 8, &rest, &rest_len) == FZN_RPC_OK && rest_len >= 64)
			m_self = QByteArray(rest, 64).toLower();
	}
	auto *siblings = new fzn_gui_siblings;
	const bool known = fzn_gui_sibling_list(&m_rpc->c, siblings) == FZN_RPC_OK;
	memset(&list, 0, sizeof list);
	int rc = fzn_rpc_object_list(&m_rpc->c, &list);
	if (rc != FZN_RPC_OK) {
		free(list.entries);
		delete siblings;
		m_status->setText(QString::fromUtf8(fzn_gui_rpc_silent(m_rpc)));
		fzn_keep_answer::said(m_status);
		return m_rpc->c.answered;
	}
	/* THE PERSON'S PLACE AND THEIR LAST ANSWER, kept across the refill
	 * (sec 1225). */
	fzn_keep_place place(m_table);
	fzn_table_still still(m_table->horizontalHeader()); /* hundreds of them, sec 2355 */
	m_table->setRowCount((int)list.count);
	m_allowed.clear();
	for (size_t i = 0; i < list.count; i++) {
		const fzn_rpc_object_t *o = &list.entries[i];
		/* A SETTER BY NAME, sec 1722: this device, a device of the estate
		 * by the name it goes by, else a host by its key's first bytes --
		 * sixteen hex digits read as a fault, not as somebody. */
		const QByteArray key = QByteArray(o->by).toLower();
		QString by;
		if (key.size() == 64 && key == m_self)
			by = tr("this device");
		for (size_t k = 0; known && by.isEmpty() && key.size() == 64 && k < siblings->count; k++)
			if (QByteArray((const char *)siblings->entries[k].host_pubkey, 32).toHex() == key
			    && siblings->entries[k].name_len)
				by = QString::fromUtf8(siblings->entries[k].name, (int)siblings->entries[k].name_len);
		if (by.isEmpty() && key.size() == 64)
			by = tr("a host %1").arg(QString::fromLatin1(key.left(8)));
		/* WHAT IT ALLOWS, in words: `*` or nothing is any word. */
		const QString allowed = QString::fromUtf8(o->allowed);
		const QString allows = allowed.isEmpty() || allowed == QStringLiteral("*")
		                               ? tr("any word")
		                               : allowed.split(QLatin1Char('|'), Qt::SkipEmptyParts).join(QStringLiteral(", "));

		m_table->setItem((int)i, 0, new QTableWidgetItem(QString::fromUtf8(o->name)));
		m_table->setItem((int)i, 1, new QTableWidgetItem(o->value[0] ? QString::fromUtf8(o->value)
		                                                             : tr("(not set)")));
		auto *by_item = new QTableWidgetItem(by);
		/* AND WHEN, on the setter's cell. */
		if (o->at_ms)
			by_item->setToolTip(tr("Set %1").arg(QLocale().toString(
			        QDateTime::fromMSecsSinceEpoch((qint64)o->at_ms), QLocale::ShortFormat)));
		m_table->setItem((int)i, 2, by_item);
		m_table->setItem((int)i, 3, new QTableWidgetItem(allows));
		m_allowed.append(QString::fromUtf8(o->allowed));
	}
	free(list.entries);
	delete siblings;
	m_status->setText(list.count ? QString() : tr("No objects."));
	select(place.restore());
	answer.restore();
	return true;
}

void fzn_objects_view::select(int row)
{
	bool chosen = row >= 0 && row < m_allowed.size();
	/* THE VALUE CHOSEN KEPT WHILE THE OBJECT IS, sec 2025: a refresh made
	 * the chooser again, its first word put back, and Set sent that. Made
	 * again only for another object, or new words; a word still allowed
	 * is kept then too, and one no longer allowed leaves none chosen. */
	const QString object = chosen && m_table->item(row, 0) ? m_table->item(row, 0)->text() : QString();
	const QString words = chosen ? m_allowed.at(row) : QString();
	if (chosen && object == m_value_object && words == m_value_words) {
		if (m_table->currentRow() != row)
			m_table->setCurrentCell(row, 0);
		return;
	}
	const QString kept = object == m_value_object ? m_value->currentText() : QString();
	m_value_object = object;
	m_value_words = words;
	m_value->clear();
	/* NOTHING CHOSEN CLEARS THE ROW TOO: an act reads the current row, and a
	 * refresh no longer clears it (sec 1225). */
	if (!chosen && m_table->currentRow() >= 0)
		m_table->setCurrentCell(-1, -1);
	if (chosen) {
		/* `on|off` NAMES THE WORDS; `*` or nothing takes any, typed. */
		const QString &allowed = m_allowed.at(row);
		bool any = allowed.isEmpty() || allowed == QStringLiteral("*");
		m_value->setEditable(any);
		if (!any) {
			m_value->addItems(allowed.split(QLatin1Char('|'), Qt::SkipEmptyParts));
			if (!kept.isEmpty())
				m_value->setCurrentIndex(m_value->findText(kept));
		} else if (!kept.isEmpty()) {
			m_value->setEditText(kept);
		}
		if (m_table->currentRow() != row)
			m_table->setCurrentCell(row, 0);
	}
	m_value->setEnabled(chosen);
	m_set->setEnabled(chosen);
	m_remove->setEnabled(chosen);
}

void fzn_objects_view::choose(const QString &value)
{
	int at = m_value->findText(value);
	if (at >= 0)
		m_value->setCurrentIndex(at);
	else if (m_value->isEditable())
		m_value->setEditText(value);
}

bool fzn_objects_view::set()
{
	int row = m_table->currentRow();
	if (row < 0 || !m_table->item(row, 0))
		return false;
	QByteArray name = m_table->item(row, 0)->text().toUtf8();
	QByteArray value = m_value->currentText().toUtf8();
	if (value.isEmpty()) {
		m_status->setText(tr("Choose a value first."));
		return false;
	}
	if (fzn_rpc_object_set(&m_rpc->c, name.constData(), value.constData()) != FZN_RPC_OK) {
		m_status->setText(QString::fromUtf8(fzn_gui_rpc_silent(m_rpc)));
		return false;
	}
	/* HELD, sec 1037: written about a second from now, so the table would
	 * still read the old value -- said, and the row shown as chosen. */
	bool held = m_rpc->c.held;
	refresh();
	/* ITS ROW FOUND AGAIN BY NAME, sec 2025: the refresh may have moved it. */
	row = -1;
	for (int r = 0; r < m_table->rowCount(); r++)
		if (m_table->item(r, 0) && m_table->item(r, 0)->text() == QString::fromUtf8(name))
			row = r;
	if (held && row >= 0) {
		m_table->setItem(row, 1, new QTableWidgetItem(QString::fromUtf8(value)));
		m_status->setText(tr("%1 is being set to %2.").arg(QString::fromUtf8(name),
		                                                     QString::fromUtf8(value)));
	} else {
		m_status->setText(tr("%1 set to %2.").arg(QString::fromUtf8(name),
		                                          QString::fromUtf8(value)));
	}
	return true;
}

void fzn_objects_view::name_new(const QString &name, const QString &words)
{
	m_new_name->setText(name);
	m_new_words->setText(words);
}

bool fzn_objects_view::add()
{
	QByteArray name = m_new_name->text().trimmed().toUtf8();
	QByteArray words = m_new_words->text().simplified().toUtf8();
	if (name.isEmpty()) {
		m_status->setText(tr("Name the object first."));
		return false;
	}
	/* EMPTY WORDS TAKE ANY WORD: the node's own default, nothing sent. */
	if (fzn_rpc_object_add(&m_rpc->c, name.constData(), words.constData()) != FZN_RPC_OK) {
		m_status->setText(QString::fromUtf8(fzn_gui_rpc_silent(m_rpc)));
		return false;
	}
	m_new_name->clear();
	m_new_words->clear();
	refresh();
	m_status->setText(tr("%1 added.").arg(QString::fromUtf8(name)));
	return true;
}

bool fzn_objects_view::remove()
{
	int row = m_table->currentRow();
	if (row < 0 || !m_table->item(row, 0))
		return false;
	QByteArray name = m_table->item(row, 0)->text().toUtf8();
	if (fzn_rpc_object_remove(&m_rpc->c, name.constData()) != FZN_RPC_OK) {
		m_status->setText(QString::fromUtf8(fzn_gui_rpc_silent(m_rpc)));
		return false;
	}
	refresh();
	m_status->setText(tr("%1 removed.").arg(QString::fromUtf8(name)));
	return true;
}

QStringList fzn_objects_view::rows() const
{
	QStringList out;
	for (int i = 0; i < m_table->rowCount(); i++)
		out.append(m_table->item(i, 0)->text() + QLatin1Char('=') + m_table->item(i, 1)->text());
	return out;
}

QStringList fzn_objects_view::offered() const
{
	QStringList out;
	for (int i = 0; i < m_value->count(); i++)
		out.append(m_value->itemText(i));
	return out;
}

QString fzn_objects_view::status() const { return m_status->text(); }

void fzn_objects_view::set_narrow(bool narrow)
{
	m_narrow_pinned = true;
	lay_narrow(narrow);
}

void fzn_objects_view::lay_narrow(bool narrow)
{
	m_narrow = narrow;
	m_table->setColumnHidden(2, narrow);
	m_table->setColumnHidden(3, narrow);
}

void fzn_objects_view::resizeEvent(QResizeEvent *event)
{
	QWidget::resizeEvent(event);
	if (!m_narrow_pinned && fzn_phone_layout(event->size().width()) != m_narrow)
		lay_narrow(!m_narrow);
}
