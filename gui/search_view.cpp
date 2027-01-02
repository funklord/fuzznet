/* The one search, as a widget: gui/search_view.h, sec 1293. */
#include "search_view.h"
#include "keep_place.h"
#include "count_words.h"
#include "answer_near.h"

#include "../search/filter.h"
#include "phone_layout.h"
#include "plain_label.h"
#include <qtkit/qtkit_field.h>
#include <qtkit/qtkit_sheet.h>
#include "combo.h"
#include <qtkit/qtkit_refill.h>

#include "rpc_ask.h"
#include "own_way.h"
#include "tab_as_read.h"

/* A FINDER'S KEYS INTO ITS LIST, sec 1975. */
#include <qtkit/qtkit_list.h>

extern "C" {
#include "../local/rpc_encoding.h"
}

#include <QComboBox>
#include <QDateTime>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QRegularExpression>
#include <QResizeEvent>
#include <QTableWidget>
#include <QTimer>
#include <QVBoxLayout>

#include <stdlib.h>
#include <string.h>

/* A ROW'S ITEM carries the hit's store and key. */
#define ROLE_STORE (Qt::UserRole)
#define ROLE_KEY (Qt::UserRole + 1)
/* STORE AND KEY TOGETHER, the hit's identity a refill finds it by (sec 2025). */
#define ROLE_ID (Qt::UserRole + 2)

/* HOW LONG A PAGE IS READ AGAIN while hosts are still answering: every
 * quarter second, as long as a remote asker's own wait (3 s, sec 1287)
 * and a little more, after which the page is what came. */
#define POLL_MS 250
#define POLLS_MAX 16

static QString words(const char *text, size_t len)
{
	char shown[4u * 128u + 1u];
	fzn_rpc_tty_escape(text, len, shown, sizeof shown);
	return QString::fromUtf8(shown);
}

/* WHERE A HIT WAS FOUND, in a person's words. */
static QString where_words(const char *store)
{
	if (!strcmp(store, "lines"))
		return QObject::tr("a conversation");
	if (!strcmp(store, "notes"))
		return QObject::tr("a note");
	if (!strcmp(store, "stickers"))
		return QObject::tr("a sticker");
	if (!strcmp(store, "contacts"))
		return QObject::tr("a contact");
	return QString::fromUtf8(store);
}

fzn_search_view::fzn_search_view(fzn_notebook_view_ask_t ask, void *ask_ctx, QWidget *parent)
    : QWidget(parent), m_rpc(new fzn_gui_rpc), m_page(new fzn_rpc_search_page_t), m_polls(0), m_asked(false)
{
	/* TOLD WHEN A HOST PINS THE LAYOUT, as every view is (sec 1580). */
	fzn_phone_layout_watch(this);
	fzn_gui_rpc_init(m_rpc, ask, ask_ctx);
	memset(m_page, 0, sizeof *m_page);

	m_find = new QLineEdit(this);
	/* NO CAPITAL FROM A PHONE'S KEYBOARD, sec 1596, nor its guesses: a search
	 * is names and words as typed. */
	m_find->setInputMethodHints(Qt::ImhNoAutoUppercase | Qt::ImhNoPredictiveText);
	m_find->setPlaceholderText(tr("Search everything"));
	m_find->setAccessibleName(tr("Words to search for"));
	m_find->setToolTip(tr("Words to find. NAME:VALUE keeps only what has it -- label:home, kind:audio/mpeg, "
	                      "genre:Jazz -- and -NAME:VALUE leaves it out"));
	m_find->setClearButtonEnabled(true);
	qtkit_name_clear_button(m_find);
	/* WHOM WITH: this user's own hosts, or one contact -- who is then told
	 * the words, and nobody else is (sec 1292). No wider than eight
	 * letters, so the row fits 320 px. */
	m_who = new fzn_combo_box(this);
	m_who->setAccessibleName(tr("Search what you share with a contact, or everything of yours"));
	m_who->setSizeAdjustPolicy(QComboBox::AdjustToMinimumContentsLengthWithIcon);
	m_who->setMinimumContentsLength(8);
	m_who->addItem(tr("Mine"), QString());
	m_go = new QPushButton(tr("Search"), this);
	m_table = new QTableWidget(0, 3, this);
	fzn_rows_own_way(m_table);
	m_table->setHorizontalHeaderLabels({ tr("Found"), tr("In"), tr("When") });
	/* WHAT WAS FOUND TAKES THE ROOM, where and when what they need, and no
	 * row numbers, which say nothing (sec 1705's pass at 320 px: the found
	 * text had the narrowest column and the date was cut). */
	m_table->horizontalHeader()->setSectionResizeMode(0, QHeaderView::Stretch);
	m_table->horizontalHeader()->setSectionResizeMode(1, QHeaderView::ResizeToContents);
	m_table->horizontalHeader()->setSectionResizeMode(2, QHeaderView::ResizeToContents);
	m_table->verticalHeader()->hide();
	m_table->setSelectionBehavior(QAbstractItemView::SelectRows);
	m_table->setSelectionMode(QAbstractItemView::SingleSelection);
	m_table->setEditTriggers(QAbstractItemView::NoEditTriggers);
	m_table->setAccessibleName(tr("What the search found"));
	m_more = new QPushButton(tr("More"), this);
	m_open_button = new QPushButton(tr("Open"), this);
	m_status = fzn_plain_label(this);
	m_status->setWordWrap(true);
	/* WHAT IS SEARCHED, said before anything is (sec 1126's rule: no blank
	 * list). */
	m_status->setText(tr("Search your conversations, notes, stickers and contacts."));
	m_timer = new QTimer(this);
	m_timer->setInterval(POLL_MS);

	m_top = new QBoxLayout(QBoxLayout::LeftToRight);
	auto *beside = new QHBoxLayout;
	m_top->addWidget(m_find, 1);
	beside->addWidget(m_who, 1);
	beside->addWidget(m_go);
	m_top->addLayout(beside);
	auto *row = new QHBoxLayout;
	row->addWidget(m_open_button);
	row->addWidget(m_more);
	row->addStretch(1);
	auto *col = new QVBoxLayout(this);
	col->addLayout(m_top);
	col->addWidget(m_table, 1);
	col->addLayout(row);
	col->addWidget(m_status);

	connect(m_go, &QPushButton::clicked, [this]() { search_chosen(); });
	qtkit_enter_key(m_find, Qt::EnterKeySearch);
	/* Down into the results; Return stays the search's own. */
	qtkit_find_by_keys(m_find, m_table);
	connect(m_find, &QLineEdit::returnPressed,
	        [this]() { search_chosen(); });
	connect(m_more, &QPushButton::clicked, [this]() { more(); });
	connect(m_open_button, &QPushButton::clicked, [this]() { open(); });
	connect(m_table, &QTableWidget::currentCellChanged, [this](int r, int, int, int) { select(r); });
	/* A SCREEN READER CHOOSES TOO, sec 1423: its double tap only selects. */
	qtkit_choose_by_screen_reader(m_table, nullptr);
	connect(m_table, &QTableWidget::cellActivated, [this](int r, int) {
		select(r);
		open();
	});
	connect(m_timer, &QTimer::timeout, [this]() {
		if (!poll() || settled() || ++m_polls >= POLLS_MAX)
			m_timer->stop();
	});
	m_more->setEnabled(false);
	select(-1);
	/* AN ACT's ANSWER UNDER THE ACT, sec 1731. */
	fzn_answer_near(this, m_status);
	fzn_tab_as_read(this);
}

fzn_search_view::~fzn_search_view()
{
	delete m_page;
	delete m_rpc;
}

void fzn_search_view::on_open(std::function<void(const QString &, const QByteArray &)> open)
{
	m_open = std::move(open);
}

bool fzn_search_view::refresh()
{
	fzn_rpc_peer_list_resp_t peers;
	size_t i;

	memset(&peers, 0, sizeof peers);
	if (fzn_rpc_peer_list(&m_rpc->c, &peers) != FZN_RPC_OK) {
		m_status->setText(QString::fromUtf8(fzn_gui_rpc_silent(m_rpc)));
		free(peers.entries);
		return m_rpc->c.answered;
	}
	/* PUT BACK ONLY WHEN IT DIFFERS and never while its list is open (sec
	 * 1989, as sec 1735's choosers): a host's poll that cleared and filled
	 * it closed the list a person had open, or moved the contact they
	 * pointed at. The one chosen is kept by name, Mine where it has gone. */
	{
		QList<qtkit_combo_item> items;

		items.append({ tr("Mine"), QString() });
		for (i = 0; i < peers.count; i++)
			if (peers.entries[i].state == FZN_RPC_CONTACT_ACTIVE) {
				const QString name = QString::fromUtf8(peers.entries[i].name);
				items.append({ tr("With %1").arg(fzn_own_way(name)), name });
			}
		const QSignalBlocker quiet(m_who);
		QString gone;

		/* WHO WAS CHOSEN GONE, sec 2199: nobody is, rather than one's own. */
		fzn_fill_choice(m_who, items, &gone);
		if (!gone.isEmpty())
			m_status->setText(tr("\"%1\" is no longer among those you can search with. Choose where to look.").arg(gone));
	}
	free(peers.entries);
	return true;
}

/* A FILTER IN THE WORDS, sec 1482: `NAME:VALUE` keeps a hit at that facet
 * -- `where NAME=VALUE`, as the search's filter takes it (sec 1324) -- and
 * `-NAME:VALUE` leaves it out, `not NAME=VALUE`; the rest are the words
 * searched. One rule for every client, `fzn_search_filter_typed` (sec
 * 1588), which a terminal reads its box by too. */
static void typed(const QString &text, QString *words, QString *where)
{
	const QByteArray in = text.toUtf8();
	QByteArray w(in.size() + 1, '\0'), f(in.size() * 4 + 16, '\0'); /* `a:b` is `where a=b` */

	if (fzn_search_filter_typed(in.constData(), w.data(), (size_t)w.size(), f.data(), (size_t)f.size()) != 0) {
		*words = text.simplified();
		where->clear();
		return;
	}
	*words = QString::fromUtf8(w.constData());
	*where = QString::fromUtf8(f.constData());
}

QString fzn_search_view::filter_of(const QString &text)
{
	QString words, where;

	typed(text, &words, &where);
	return where;
}

QString fzn_search_view::filter_free(const QString &text)
{
	QString words, where;

	typed(text, &words, &where);
	return words;
}

/* ASK FOR A PAGE: the first, or the one after the last hit shown. */
bool fzn_search_view::ask_page(bool next)
{
	const QByteArray w = filter_free(m_words).toUtf8(), with = m_with.toUtf8(), where = m_where.toUtf8();
	fzn_rpc_search_hit_t after;
	size_t asked = 0;

	if (next) {
		if (!m_page->count)
			return false;
		after = m_page->hits[m_page->count - 1u];
	}
	m_timer->stop();
	if (fzn_rpc_search_fetch_where(&m_rpc->c, with.isEmpty() ? nullptr : with.constData(), w.constData(),
	                               where.isEmpty() ? nullptr : where.constData(), next ? &after : nullptr, &asked)
	    != FZN_RPC_OK) {
		m_status->setText(QString::fromUtf8(fzn_gui_rpc_silent(m_rpc)));
		return false;
	}
	m_asked = true;
	m_polls = 0;
	if (!poll())
		return false;
	if (!settled())
		m_timer->start();
	return true;
}

/* AS THE PERSON SET IT: with nobody chosen, nobody's words are searched. */
bool fzn_search_view::search_chosen()
{
	if (m_who->count() && m_who->currentIndex() < 0) {
		m_status->setText(tr("Choose where to look."));
		return false;
	}
	return search(m_find->text(), m_who->currentData().toString());
}

bool fzn_search_view::search(const QString &text, const QString &with)
{
	m_words = text.trimmed();
	m_with = with;
	m_where = filter_of(m_words);
	/* A FILTER ALONE LISTS (sec 1582): `kind:audio` every audio file. */
	if (filter_free(m_words).isEmpty() && m_where.isEmpty()) {
		m_status->setText(tr("Say what to search for."));
		return false;
	}
	m_find->setText(m_words);
	m_who->setCurrentIndex(m_who->findData(with));
	return ask_page(false);
}

bool fzn_search_view::more()
{
	return m_page->more && ask_page(true);
}

bool fzn_search_view::poll()
{
	if (!m_asked)
		return false;
	if (fzn_rpc_search_get(&m_rpc->c, m_page) != FZN_RPC_OK) {
		m_status->setText(QString::fromUtf8(fzn_gui_rpc_silent(m_rpc)));
		return false;
	}
	show_page();
	return true;
}

bool fzn_search_view::settled() const
{
	return m_asked && m_page->answered + m_page->late >= m_page->asked;
}

void fzn_search_view::show_page()
{
	size_t i;
	/* THE HIT CHOSEN KEPT BY ITS STORE AND KEY, sec 2025: kept by its row
	 * number, a host answering late with a better hit put it above, and
	 * Open opened that one. A hit no longer on the page leaves none chosen. */
	fzn_keep_place place(m_table, 0, ROLE_ID);

	m_table->setRowCount((int)m_page->count);
	for (i = 0; i < m_page->count; i++) {
		const fzn_rpc_search_hit_t *h = &m_page->hits[i];
		const QString when = h->time_ms ? QDateTime::fromMSecsSinceEpoch((qint64)h->time_ms)
		                                          .toString(QStringLiteral("yyyy-MM-dd hh:mm"))
		                                : QString();

		m_table->setItem((int)i, 0, new QTableWidgetItem(words(h->snippet, h->snippet_len)));
		m_table->setItem((int)i, 1, new QTableWidgetItem(where_words(h->store)));
		m_table->setItem((int)i, 2, new QTableWidgetItem(when));
		m_table->item((int)i, 0)->setData(ROLE_STORE, QString::fromUtf8(h->store));
		m_table->item((int)i, 0)->setData(ROLE_KEY, QByteArray((const char *)h->key, (int)h->key_len));
		m_table->item((int)i, 0)->setData(ROLE_ID, QString::fromUtf8(h->store) + QLatin1Char('\n')
		                                                   + QString::fromLatin1(QByteArray((const char *)h->key,
		                                                                                    (int)h->key_len)
		                                                                                 .toHex()));
	}
	/* HOW FAR ANSWERED: a page is not called whole while a host asked has
	 * not answered (sec 1287's fourth rule). */
	QString said = m_page->count ? tr("%n found", nullptr, (int)m_page->count) : tr("Nothing found");
	if (m_page->asked) {
		if (m_page->answered + m_page->late < m_page->asked)
			said += tr("; %1 of %2 answered so far").arg(m_page->answered).arg(fzn_count_words(m_page->asked, "host", "hosts"));
		else if (m_page->late)
			said += tr("; %1 of %2 did not answer").arg(m_page->late).arg(fzn_count_words(m_page->asked, "host", "hosts"));
	}
	/* NOT EVERYTHING SEARCHED, sec 1328: a page is never called whole when
	 * a store stopped short of what it holds. */
	if (m_page->partial)
		said += tr("; only the newest were searched");
	m_status->setText(said + QStringLiteral("."));
	m_more->setEnabled(m_page->more != 0);
	place.restore();
	select(m_table->currentRow());
}

void fzn_search_view::select(int row)
{
	/* THE ROW CHOSEN ON THE TABLE TOO, sec 1356: `open` reads the table's
	 * current row, so a host calling `select(2); open()` as the header has
	 * it opened whatever row was current, or nothing (fuzzypickles' window
	 * suite). Set only where it moves, so the table's own signal, which
	 * comes here, does not come round again. */
	if (row >= 0 && row < m_table->rowCount() && row != m_table->currentRow())
		m_table->setCurrentCell(row, 0);
	m_open_button->setEnabled(row >= 0 && row < m_table->rowCount() && m_open);
}

bool fzn_search_view::open()
{
	const int r = m_table->currentRow();

	if (r < 0 || r >= m_table->rowCount() || !m_open)
		return false;
	m_open(m_table->item(r, 0)->data(ROLE_STORE).toString(), m_table->item(r, 0)->data(ROLE_KEY).toByteArray());
	return true;
}

QStringList fzn_search_view::rows() const
{
	QStringList out;

	for (int r = 0; r < m_table->rowCount(); r++)
		out << m_table->item(r, 0)->text() + QStringLiteral(" | ") + m_table->item(r, 1)->text()
		               + QStringLiteral(" | ") + m_table->item(r, 2)->text();
	return out;
}

QString fzn_search_view::status() const
{
	return m_status->text();
}

void fzn_search_view::set_narrow(bool narrow)
{
	m_narrow_pinned = true;
	lay_narrow(narrow);
}

/* ON A PHONE'S WIDTH, what was found and where; when gives way. */
void fzn_search_view::lay_narrow(bool narrow)
{
	m_narrow = narrow;
	m_table->setColumnHidden(2, narrow);
}

void fzn_search_view::resizeEvent(QResizeEvent *event)
{
	QWidget::resizeEvent(event);
	/* THE WORDS ON A LINE OF THEIR OWN where beside the two they would have less than twelve
	 * letters, sec 2370: with large letters a phone showed four of them. */
	m_top->setDirection(contentsRect().width() - m_who->sizeHint().width() - m_go->sizeHint().width()
	                                            < 12 * m_find->fontMetrics().averageCharWidth()
	                            ? QBoxLayout::TopToBottom
	                            : QBoxLayout::LeftToRight);
	if (!m_narrow_pinned && fzn_phone_layout(event->size().width()) != m_narrow)
		lay_narrow(!m_narrow);
}
