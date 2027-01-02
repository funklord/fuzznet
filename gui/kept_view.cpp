/* The lines a person keeps: gui/kept_view.h, sec 2185. */
#include "kept_view.h"
#include "answer_near.h"
#include "conversation_name.h"
#include "day_words.h"
#include "keep_place.h"
#include "line_words.h"
#include "phone_layout.h"
#include "plain_label.h"
#include "rpc_ask.h"
#include "own_way.h"
#include "tab_as_read.h"
#include <qtkit/qtkit_field.h>
#include <qtkit/qtkit_flow_layout.h>
#include <qtkit/qtkit_list.h>
#include <qtkit/qtkit_refill.h>
#include <qtkit/qtkit_sheet.h>

extern "C" {
#include "../local/rpc_encoding.h"
#include "../messages/reply.h"
}

#include <QDateTime>
#include <QHash>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QPushButton>
#include <QScopedPointer>
#include <QVBoxLayout>

#include <stdlib.h>
#include <string.h>

#define ROLE_LINE (Qt::UserRole) /* KEY and ID, by which a refill finds the row chosen */

static QString shown_name(const char *name, size_t len)
{
	char out[4u * 64u + 1u];

	fzn_rpc_tty_escape(name, len, out, sizeof out);
	return QString::fromUtf8(out);
}

fzn_kept_view::fzn_kept_view(fzn_notebook_view_ask_t ask, void *ask_ctx, QWidget *parent)
    : QWidget(parent), m_rpc(new fzn_gui_rpc)
{
	fzn_phone_layout_watch(this);
	fzn_gui_rpc_init(m_rpc, ask, ask_ctx);
	m_find = new QLineEdit(this);
	m_find->setInputMethodHints(Qt::ImhNoAutoUppercase | Qt::ImhNoPredictiveText);
	m_find->setPlaceholderText(tr("Find in what you keep"));
	m_find->setAccessibleName(tr("Words to find in the lines you keep"));
	m_find->setClearButtonEnabled(true);
	qtkit_name_clear_button(m_find);
	m_list = new QListWidget(this);
	m_list->setAccessibleName(tr("Lines you keep"));
	m_list->setWordWrap(true);
	m_list->setAlternatingRowColors(true);
	m_list->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
	m_list->setVerticalScrollMode(QAbstractItemView::ScrollPerPixel);
	m_show = new QPushButton(tr("Show in the chat"), this);
	m_let_go = new QPushButton(tr("Keep no more"), this);
	m_more = new QPushButton(tr("Show more"), this);
	m_status = fzn_plain_label(this);
	m_status->setWordWrap(true);

	auto *acts = new qtkit_flow_layout(nullptr, -1, -1, -1);
	acts->addWidget(m_show);
	acts->addWidget(m_let_go);
	acts->addWidget(m_more);
	auto *col = new QVBoxLayout(this);
	col->addWidget(m_find);
	col->addWidget(m_list, 1);
	col->addLayout(acts);
	col->addWidget(m_status);

	qtkit_enter_key(m_find, Qt::EnterKeySearch);
	qtkit_find_by_keys(m_find, m_list);
	connect(m_find, &QLineEdit::textChanged, [this](const QString &) {
		m_room = FZN_KEPT_ROWS;
		lay_out();
	});
	connect(m_list, &QListWidget::currentRowChanged, [this](int) { chosen(); });
	connect(m_list, &QListWidget::itemActivated, [this](QListWidgetItem *) { open(); });
	qtkit_choose_by_screen_reader(m_list, nullptr);
	connect(m_show, &QPushButton::clicked, [this]() { open(); });
	connect(m_let_go, &QPushButton::clicked, [this]() { keep_no_more(); });
	connect(m_more, &QPushButton::clicked, [this]() { show_more(); });
	m_more->hide();
	chosen();
	fzn_answer_near(this, m_status);
	fzn_tab_as_read(this);
}

fzn_kept_view::~fzn_kept_view() { delete m_rpc; }

void fzn_kept_view::on_open(std::function<void(const QString &, const QByteArray &, const QByteArray &)> open)
{
	m_open = std::move(open);
}

void fzn_kept_view::set_hidden_file_words(fzn_hidden_file_words_t words)
{
	m_hidden_file_words = std::move(words);
	refresh();
}

bool fzn_kept_view::refresh()
{
	fzn_rpc_kept_line_t *rows = nullptr;
	/* A GROUP'S PEOPLE, asked once, and only where a line of it names somebody. */
	QHash<QByteArray, QVector<fzn_rpc_person_t>> people;
	QScopedPointer<fzn_rpc_inbox_entry_t> said(new fzn_rpc_inbox_entry_t);
	const QByteArray you = tr("you").toUtf8();
	const QDate today = QDate::currentDate();
	size_t count = 0;

	if (fzn_rpc_kept_lines(&m_rpc->c, &rows, &count) != FZN_RPC_OK) {
		m_status->setText(QString::fromUtf8(fzn_gui_rpc_silent(m_rpc)));
		return m_rpc->c.answered;
	}
	m_lines.clear();
	m_lines.reserve((int)count);
	for (size_t i = 0; i < count; i++) {
		const fzn_rpc_kept_line_t &k = rows[i];
		const QDateTime when = QDateTime::fromMSecsSinceEpoch((qint64)k.stime_ms);
		line l;

		l.key = QByteArray((const char *)k.key, (int)sizeof k.key);
		l.id = QByteArray((const char *)k.id, (int)sizeof k.id);
		l.group = k.group != 0;
		l.outgoing = k.outgoing != 0;
		l.here = k.here != 0;
		if (k.name_len)
			l.name = (l.group ? QStringLiteral("@") : QString()) + QString::fromUtf8(k.name, (int)k.name_len);
		/* WHO SAID IT AND WHERE; a conversation held no more has no name left. */
		const QString where = fzn_own_way(shown_name(k.name, k.name_len));
		const QString who = l.name.isEmpty() ? l.outgoing ? tr("You, in a chat that is gone") : tr("From a chat that is gone")
		                    : l.group ? l.outgoing ? tr("You in %1").arg(where)
		                                : k.sender_len
		                                        ? tr("%1 in %2").arg(fzn_own_way(shown_name(k.sender, k.sender_len)), where)
		                                        : where
		                    : l.outgoing ? tr("You to %1").arg(where)
		                                 : where;
		l.head = tr("%1, %2, %3").arg(fzn_own_way(who), fzn_day_words(when.date(), today), when.toString(QStringLiteral("HH:mm")));
		if (!k.readable) {
			l.words = tr("Its words have not come to this device yet.");
		} else {
			const char *own = fzn_message_own_text(k.text, k.text_len, &said->text_len);

			said->text_len = qMin(said->text_len, sizeof said->text - 1u);
			memcpy(said->text, own, said->text_len);
			said->text[said->text_len] = '\0';
			if (fzn_rpc_names_somebody(said.data())) {
				if (l.group && !l.name.isEmpty() && !people.contains(l.key)) {
					fzn_rpc_person_t *in = nullptr;
					size_t n = 0;
					const QByteArray group = l.name.mid(1).toUtf8();

					if (fzn_rpc_group_people(&m_rpc->c, group.constData(), (size_t)group.size(), &in, &n) != FZN_RPC_OK)
						n = 0;
					people.insert(l.key, QVector<fzn_rpc_person_t>(in, in + n));
					free(in);
				}
				const QVector<fzn_rpc_person_t> of = people.value(l.key);

				(void)fzn_rpc_names_said(of.constData(), (size_t)of.size(), you.constData(), said.data());
			}
			l.words = fzn_line_words(said->text, said->text_len, m_hidden_file_words);
		}
		m_lines << l;
	}
	free(rows);
	lay_out();
	return true;
}

/* THE ROWS, those with every word looked for in them, in their order. */
void fzn_kept_view::lay_out()
{
	const QStringList looked_for = m_find->text().simplified().split(QLatin1Char(' '), Qt::SkipEmptyParts);
	int found = 0;

	{
		const QSignalBlocker quiet(m_list);
		fzn_keep_place place(m_list, 0, ROLE_LINE);

		m_list->clear();
		m_shown.clear();
		for (int i = 0; i < m_lines.size(); i++) {
			const line &l = m_lines[i];
			bool has = true;

			for (const QString &w : looked_for)
				has = has && (l.words.contains(w, Qt::CaseInsensitive) || l.head.contains(w, Qt::CaseInsensitive));
			if (!has || ++found > m_room)
				continue;
			auto *item = new QListWidgetItem(l.head + QLatin1Char('\n') + fzn_own_way(l.words)
			                                         + (l.here ? QString() : QLatin1Char('\n') + tr("No longer in the chat.")),
			                                 m_list);
			item->setData(ROLE_LINE, l.key + l.id);
			m_shown << i;
		}
	}
	m_more->setVisible(found > m_room);
	m_status->setText(m_lines.isEmpty() ? tr("You keep no lines. Choose Keep in a line's menu, and it stays here when the "
	                                         "chat is cleared or old lines go.")
	                  : !found          ? tr("Nothing you keep has \"%1\" in it.").arg(fzn_own_way(m_find->text().simplified()))
	                                    : QString());
	chosen();
}

const fzn_kept_view::line *fzn_kept_view::at() const
{
	const int row = m_list->currentRow();

	return row >= 0 && row < m_shown.size() ? &m_lines[m_shown[row]] : nullptr;
}

void fzn_kept_view::chosen()
{
	const line *l = at();

	m_show->setEnabled(l && l->here && !l->name.isEmpty() && m_open);
	m_let_go->setEnabled(l != nullptr);
}

void fzn_kept_view::find(const QString &words) { m_find->setText(words); }
void fzn_kept_view::select(int row) { m_list->setCurrentRow(row); }

bool fzn_kept_view::open()
{
	const line *l = at();

	if (!l || !m_open)
		return false;
	if (!l->here || l->name.isEmpty()) {
		m_status->setText(tr("The chat no longer has this line. What you keep of it is here."));
		return false;
	}
	/* COPIED: the host may refresh this view on its way. */
	const line to = *l;
	m_open(to.name, to.key, to.id);
	return true;
}

bool fzn_kept_view::keep_no_more()
{
	const line *l = at();

	if (!l)
		return false;
	const QByteArray who = (l->group ? QByteArray("@") : QByteArray()) + l->key.toHex();
	const bool only = !l->here;

	if (only && !m_again.confirmed(QString::fromLatin1(l->key.toHex() + l->id.toHex()))) {
		m_status->setText(tr("The chat no longer has this line: this is your only copy. Press \"Keep no more\" again to delete it."));
		return false;
	}
	if (fzn_rpc_message_keep(&m_rpc->c, who.constData(), (size_t)who.size(), l->outgoing ? 1 : 0,
	                         (const uint8_t *)l->id.constData(), 0)
	    != FZN_RPC_OK) {
		m_status->setText(QString::fromUtf8(fzn_gui_rpc_silent(m_rpc)));
		return false;
	}
	if (!refresh())
		return false;
	if (m_status->text().isEmpty())
		m_status->setText(only ? tr("Deleted.") : tr("Kept no more. It is still in the chat."));
	return true;
}

bool fzn_kept_view::show_more()
{
	if (m_more->isHidden())
		return false;
	m_room += FZN_KEPT_ROWS;
	lay_out();
	return true;
}

QStringList fzn_kept_view::rows() const
{
	QStringList out;

	for (int i = 0; i < m_list->count(); i++)
		out << m_list->item(i)->text();
	return out;
}

QString fzn_kept_view::status() const { return m_status->text(); }
