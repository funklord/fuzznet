/* Contacts and pairing requests as a widget: gui/contacts_view.h, sec 1107. */
#include "contacts_view.h"
#include "face.h"
#include "tab_as_read.h"
#include "type_here.h"
#include "ask_aside.h"
#include "blocked_people.h"
#include "contrast.h"
#include "compact.h"
#include "count_words.h"
#include "answer_near.h"
#include "combo.h"
#include "own_address_row.h"
#include "plain_label.h"
#include "phone_layout.h"
#include <qtkit/qtkit_field.h>
#include <qtkit/qtkit_sheet.h>
#include <qtkit/qtkit_activity.h>
#include "keep_place.h"
#include <qtkit/qtkit_refill.h>
#include "qr_view.h"
#include "qr_frame.h"
#include "group_join_view.h"
#include "camera_feed.h"
#include <qtkit/qtkit_flow_layout.h>
#include "allow_way.h"
#include "check_view.h"

#include "rpc_ask.h"
#include "share_reach.h"
#include "own_way.h"

#include <QByteArray>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QHideEvent>
#include <QImage>
#include <QPixmap>
#include <QClipboard>
#include <QDateTime>
#include <QComboBox>
#include <QFileDialog>
#include <QGuiApplication>
#include <QHash>
#include <QSet>
#include <QLabel>
#include <QMap>
#include <QLineEdit>
#include <QPushButton>
#include <QResizeEvent>
#include <QTableWidget>
#include <QVBoxLayout>
#include <QVector>

#include <memory>

#include <stdlib.h>
#include <string.h>

struct fzn_contacts_view::keys {
	QVector<QByteArray> contact; /* each contact's user key, 32 bytes */
	QVector<uint8_t> state;      /* each contact's fzn_rpc_contact_state_t */
	QVector<QByteArray> request; /* each request's host key, 32 bytes */
	QMap<QByteArray, QStringList> with; /* the groups shared with each asker, once read */
	QMap<QByteArray, QByteArray> by;     /* and the contact who introduced them */
	QHash<QByteArray, quint64> checked; /* since when, by a contact's key (sec 1873) */
	QSet<QByteArray> waiting; /* whom this user asked and who had not answered at the last look */
	QSet<QByteArray> unheard; /* and those of them whose time to answer is over */
};

static void checked_kept(void *ctx, const uint8_t key[32], uint64_t checked_s)
{
	static_cast<QHash<QByteArray, quint64> *>(ctx)->insert(QByteArray((const char *)key, 32), checked_s);
}

/* A KEY'S FIRST 8 BYTES IN HEX, as the node names a host it has no name for. */
static QString short_key(const uint8_t *key)
{
	return QString::fromLatin1(QByteArray((const char *)key, 8).toHex());
}

/* WHERE A CONTACT STANDS, in words, sec 1118: nothing for an ordinary one. */
static QString state_words(uint8_t state)
{
	switch (state) {
	case FZN_RPC_CONTACT_SUSPENDED:
		return QObject::tr("Removed on another of your hosts");
	case FZN_RPC_CONTACT_RETIRED:
		return QObject::tr("Removed for good");
	case FZN_RPC_CONTACT_ABSENT:
		return QObject::tr("No longer held by your hosts");
	case FZN_RPC_CONTACT_ACTIVE:
		break;
	}
	return QString();
}

static QTableWidget *table(QWidget *parent, const QStringList &heads)
{
	auto *t = new QTableWidget(0, heads.size(), parent);
	t->setHorizontalHeaderLabels(heads);
	t->horizontalHeader()->setStretchLastSection(true);
	/* NO ROW NUMBERS, which say nothing and take a phone's room (sec 1705). */
	t->verticalHeader()->hide();
	/* EVERY COLUMN BUT THE LAST WHOLE: a short key was cut to
	 * "b0b000000..." at its default width with the row's room free
	 * (sec 1705's pass); the last takes the rest. */
	for (int c = 0; c + 1 < heads.size(); c++)
		t->horizontalHeader()->setSectionResizeMode(c, QHeaderView::ResizeToContents);
	t->setSelectionBehavior(QAbstractItemView::SelectRows);
	t->setSelectionMode(QAbstractItemView::SingleSelection);
	t->setEditTriggers(QAbstractItemView::NoEditTriggers);
	fzn_rows_own_way(t);
	return t;
}

fzn_contacts_view::fzn_contacts_view(fzn_notebook_view_ask_t ask, void *ask_ctx, QWidget *parent)
    : QWidget(parent), m_rpc(new fzn_gui_rpc), m_aside(new fzn_ask_aside(this, ask, ask_ctx)),
      m_faces(new fzn_faces(this, ask, ask_ctx, [this]() { draw_faces(); })), m_giving(new fzn_ask_aside(this, ask, ask_ctx)),
      m_with(new fzn_ask_aside(this, ask, ask_ctx)),
      m_keys(new keys)
{
	/* TOLD WHEN A HOST PINS THE LAYOUT, sec 1580. */
	fzn_phone_layout_watch(this);
	fzn_gui_rpc_init(m_rpc, ask, ask_ctx);

	m_contacts = table(this, { tr("Contact"), tr("Key"), tr("State") });
	m_refill = new qtkit_refill(m_contacts, [this]() { (void)refresh(); });
	m_requests = table(this, { tr("Asks to be called"), tr("Their host's key"), tr("From") });
	m_name = new QLineEdit(this);
	m_name->setPlaceholderText(tr("Name"));
	m_approve = new QPushButton(tr("Approve"), this);
	m_approve_why = fzn_plain_label(this);
	m_approve_why->setWordWrap(true);
	m_approve_why->setAccessibleName(tr("Why Approve waits"));
	m_approve_why->hide();
	m_reject = new QPushButton(tr("Reject"), this);
	m_block_request = new QPushButton(tr("Block"), this);
	m_block_request->setAccessibleName(tr("Block who asks"));
	m_block_request->setToolTip(tr("Turned away, and never asked by them again, on any device of yours"));
	m_block_contact = new QPushButton(tr("Block"), this);
	m_block_contact->setAccessibleName(tr("Block this contact"));
	m_block_contact->setToolTip(tr("Removed, and never asked by them again, on any device of yours"));
	m_blocked = new fzn_blocked_list(ask, ask_ctx, this);
	m_blocked->point([this]() { return m_faces->point(); });
	m_blocked->on_said([this](const QString &line) { say(line); });
	m_blocked->on_changed([this]() { (void)refresh(); });
	m_blocked->on_read([this]() { show_put_back(); });
	m_rename = new QPushButton(tr("Rename"), this);
	m_remove = new QPushButton(tr("Remove"), this);
	m_ask_again = new QPushButton(tr("Ask again"), this);
	m_ask_again->setToolTip(tr("Asked anew to be a contact, by the card you have of them"));
	m_ask_again->hide();
	m_put_back = new QPushButton(tr("Add them back"), this);
	m_put_back->hide();
	m_refresh = new QPushButton(tr("Refresh"), this);
	m_my_card = new QPushButton(tr("Copy my card"), this);
	m_my_card->setToolTip(tr("Copy this host's card, to send to whom you want as a contact"));
	m_add = new QPushButton(tr("Add from a card"), this);
	m_add->setToolTip(tr("Ask to be a contact of whoever sent you their card"));
	m_shared = fzn_plain_label(this);
	m_shared->setWordWrap(true);
	m_shared->setAccessibleName(tr("What the chosen contact may fetch"));
	m_status = fzn_plain_label(this);
	m_status->setWordWrap(true);

	/* NAMED FOR A SCREEN READER, and in three rows rather than one, sec
	 * 1120: the name line and five buttons side by side made the view 492
	 * px, past a folding phone's 320 px cover screen. */
	m_requests->setAccessibleName(tr("Waiting to become contacts"));
	m_contacts->setAccessibleName(tr("Contacts"));
	m_name->setAccessibleName(tr("Name"));
	auto *answer = new qtkit_flow_layout(nullptr, 0, -1, -1);
	answer->addWidget(m_approve);
	answer->addWidget(m_reject);
	answer->addWidget(m_block_request);
	auto *change = new qtkit_flow_layout(nullptr, 0, -1, -1);
	change->addWidget(m_ask_again);
	change->addWidget(m_rename);
	change->addWidget(m_remove);
	change->addWidget(m_block_contact);
	change->addWidget(m_put_back);
	change->addWidget(m_refresh);
	/* ONE UNDER THE OTHER where side by side they would not fit
	 * (fuzzypickles' Android walk, item 10): at a phone's font scale 2.0
	 * the two side by side made the page scroll sideways. A flow wraps
	 * them, and asks no more width than the wider. */
	auto *cards = new qtkit_flow_layout(nullptr, 0, -1, -1);
	cards->addWidget(m_my_card);
	cards->addWidget(m_add);
	/* THEIR CARD ASKED INLINE (sec 1515): a line under the list, where a
	 * dialog was a second window, the abort under TalkBack. */
	m_card_row = new QWidget(this);
	m_card = new QLineEdit(m_card_row);
	m_card->setPlaceholderText(tr("Their card, or a group's code, as they sent it (FZC1:..., FZG1:...)"));
	m_card->setAccessibleName(tr("Their card"));
	/* THEIR NAME AND THIS USER'S, sec 2337, each on a line that says whose: the name was taken
	 * from the one for whoever is chosen in the list, and a card read with bob chosen added
	 * ada as "bob"; and who was asked read no name at all. */
	m_card_name = new QLineEdit(m_card_row);
	m_card_name->setPlaceholderText(tr("The name on their card"));
	m_card_name->setAccessibleName(tr("What you call them"));
	m_card_self = new QLineEdit(m_card_row);
	m_card_self->setPlaceholderText(tr("None: they see a few digits of your key"));
	m_card_self->setAccessibleName(tr("Your name, as they will read it"));
	auto *ask_card = m_ask_card = new QPushButton(tr("Ask"), m_card_row);
	auto *cancel_card = new QPushButton(tr("Cancel"), m_card_row);
	/* THEIR CARD SCANNED (sec 1559), as the devices view scans a join
	 * code: a phone's camera at the card another phone shows. */
	m_reader = new fzn_qr_frame_reader;
	m_scan_card = new QPushButton(tr("Scan"), m_card_row);
	m_scan_card->setAccessibleName(tr("Scan their card with the camera"));
	m_scan_card->setEnabled(fzn_qr_frame_reader::built() && fzn_camera_feed::built());
	m_camera = new fzn_camera_feed(
	        this, [this](const QImage &frame) { camera_frame(frame); },
	        [this]() {
		        stop_camera();
		        camera_trouble();
	        });
	m_camera->set_gray(true);
	/* WHAT THE CAMERA SEES, shown while it scans (fuzzypickles' Android
	 * walk, item 2): "Point the camera at the card" over nothing left the
	 * person aiming blind. */
	m_viewfinder = fzn_plain_label(m_card_row);
	m_viewfinder->setAccessibleName(tr("What the camera sees"));
	m_viewfinder->setAlignment(Qt::AlignCenter);
	m_viewfinder->hide();
	/* THE CARD ON A LINE OF ITS OWN, its acts under it: four in a row were
	 * wider than a 320 px screen (sec 1559). */
	{
		auto *card_col = new QVBoxLayout(m_card_row);
		fzn_no_margins(card_col);
		auto *row = new qtkit_flow_layout(nullptr, 0, -1, -1);
		card_col->addWidget(m_card);
		card_col->addWidget(m_viewfinder);
		card_col->addWidget(fzn_plain_label(tr("What you call them"), m_card_row));
		card_col->addWidget(m_card_name);
		card_col->addWidget(fzn_plain_sentence(tr("Your name, as they will read it"), m_card_row));
		card_col->addWidget(m_card_self);
		row->addWidget(ask_card);
		row->addWidget(m_scan_card);
		row->addWidget(cancel_card);
		card_col->addLayout(row);
		/* THE WAY ON FROM A REFUSED CAMERA, the host's (fuzzypickles'
		 * Android walk, item 12): offered only where it gives one. */
		m_allow_camera = new QPushButton(fzn_allow_words(), m_card_row);
		m_allow_camera->setAccessibleName(tr("Allow the camera in the system's settings"));
		m_allow_camera->hide();
		connect(m_allow_camera, &QPushButton::clicked, [this]() {
			if (fzn_allow(FZN_ALLOW_CAMERA))
				m_allow_camera->hide();
		});
		card_col->addWidget(m_allow_camera, 0, Qt::AlignLeft);
	}
	m_card_row->hide();
	connect(m_scan_card, &QPushButton::clicked, [this]() {
		if (m_camera->running()) {
			stop_camera();
			return;
		}
		if (!m_camera->start()) {
			camera_trouble();
			return;
		}
		m_scanned.clear();
		m_scan_card->setText(tr("Stop the camera"));
		say(tr("Point the camera at the card on their screen."));
	});
	connect(ask_card, &QPushButton::clicked, [this]() {
		if (add_cards(m_card->text())) {
			stop_camera();
			close_card();
		}
	});
	qtkit_enter_key(m_card, Qt::EnterKeySend);
	connect(m_card, &QLineEdit::returnPressed, [ask_card]() { ask_card->click(); });
	qtkit_enter_key(m_card_name, Qt::EnterKeySend);
	qtkit_enter_key(m_card_self, Qt::EnterKeySend);
	connect(m_card_name, &QLineEdit::returnPressed, [ask_card]() { ask_card->click(); });
	connect(m_card_self, &QLineEdit::returnPressed, [ask_card]() { ask_card->click(); });
	connect(cancel_card, &QPushButton::clicked, [this]() {
		stop_camera();
		close_card();
	});
	auto *col = new QVBoxLayout(this);
	/* THE REQUESTS ONLY WHEN SOMEBODY ASKS (sec 1800): a title, an empty
	 * table and two greyed buttons took a third of a phone's screen from
	 * the contacts for nobody. */
	m_requests_box = new QWidget(this);
	{
		auto *box = new QVBoxLayout(m_requests_box);

		box->setContentsMargins(0, 0, 0, 0); /* qtty-allow: none at all, in pixels or cells */
		box->addWidget(fzn_plain_sentence(tr("Waiting to become contacts"), m_requests_box));
		box->addWidget(m_requests, 1);
	}
	m_requests_box->hide();
	col->addWidget(m_requests_box, 1);
	col->addWidget(fzn_plain_label(tr("Contacts"), this));
	col->addWidget(m_contacts, 2);
	col->addWidget(m_name);
	/* APPROVE BESIDE THE NAME IT APPROVES UNDER (fuzzypickles' Android
	 * walk, item 4): above the contacts, it was off a phone's screen while
	 * the name below them was typed. Shown with the requests. */
	m_answer_row = new QWidget(this);
	{
		auto *row = new QVBoxLayout(m_answer_row);

		fzn_no_margins(row);
		row->addLayout(answer);
		row->addWidget(m_approve_why);
	}
	m_answer_row->hide();
	col->addWidget(m_answer_row);
	col->addLayout(change);
	col->addWidget(m_blocked);
	/* IS IT REALLY THEM, sec 1873: for a contact chosen, and closed until asked for. */
	m_check_open = new QPushButton(tr("Is it really them?"), this);
	m_check_open->setCheckable(true);
	m_check_open->setToolTip(fzn_plain_tip(tr("A number to compare with them, to know that nobody stands between you")));
	m_check_open->hide();
	m_check = new fzn_check_view(ask, ask_ctx, this);
	m_check->hide();
	m_check->on_block([this]() { return block_contact(); });
	/* MET, AND THEIR OWN SCREEN READ, sec 2410: offered once their card was. */
	m_met_button = new QPushButton(tr("They showed it to me themselves"), this);
	m_met_button->hide();
	connect(m_met_button, &QPushButton::clicked, [this]() { say_met(); });
	connect(m_check_open, &QPushButton::clicked, [this](bool on) { open_check(on); });
	col->addWidget(m_check_open, 0, Qt::AlignLeft);
	col->addWidget(m_check);
	/* THIS USER'S PICTURE (sec 2225), beside their card: what a contact sees of them. Hidden
	 * until the node has said that it knows of pictures. */
	m_picture_box = new QWidget(this);
	{
		auto *row = new QHBoxLayout(m_picture_box);
		auto *side = new QVBoxLayout;
		auto *acts = new qtkit_flow_layout(nullptr, 0, -1, -1);

		fzn_no_margins(row);
		m_picture = fzn_plain_label(m_picture_box);
		m_picture->setObjectName(QStringLiteral("contacts_my_picture"));
		m_picture_said = fzn_plain_label(m_picture_box);
		m_picture_said->setWordWrap(true);
		m_picture_choose = new QPushButton(tr("Choose a picture..."), m_picture_box);
		m_picture_choose->setAccessibleName(tr("Choose a picture of you"));
		m_picture_clear = new QPushButton(tr("Take it away"), m_picture_box);
		m_picture_clear->setAccessibleName(tr("Take your picture away"));
		acts->addWidget(m_picture_choose);
		acts->addWidget(m_picture_clear);
		side->addWidget(m_picture_said);
		side->addLayout(acts);
		row->addWidget(m_picture, 0, Qt::AlignTop);
		row->addLayout(side, 1);
	}
	m_picture_box->hide();
	col->addWidget(m_picture_box);
	/* WHAT THEY CALL THEMSELVES, sec 2267: for those who know them only from a group. */
	m_called_row = new QWidget(this);
	{
		auto *side = new QVBoxLayout(m_called_row);
		auto *row = new QHBoxLayout;
		auto *told = fzn_plain_label(tr("Your name, for people in your groups who do not have you as a contact:"), m_called_row);

		fzn_no_margins(side);
		told->setWordWrap(true);
		m_called = new QLineEdit(m_called_row);
		m_called->setObjectName(QStringLiteral("contacts_my_name"));
		m_called->setPlaceholderText(tr("None: they see a few digits of your key"));
		m_called->setAccessibleName(tr("Your name, for people in your groups"));
		m_called_save = new QPushButton(tr("Save name"), m_called_row);
		m_called_save->setEnabled(false);
		row->addWidget(m_called, 1);
		row->addWidget(m_called_save);
		side->addWidget(told);
		side->addLayout(row);
	}
	m_called_row->hide();
	col->addWidget(m_called_row);
	qtkit_enter_key(m_called, Qt::EnterKeyDone);
	connect(m_called, &QLineEdit::textChanged, [this](const QString &now) { m_called_save->setEnabled(now.trimmed() != m_called_was); });
	connect(m_called, &QLineEdit::returnPressed, [this]() {
		if (m_called_save->isEnabled())
			m_called_save->click();
	});
	connect(m_called_save, &QPushButton::clicked, [this]() { (void)set_my_name(m_called->text()); });
	connect(m_picture_choose, &QPushButton::clicked, [this]() {
		const QString path = QFileDialog::getOpenFileName(this, tr("A picture of you"), QString(),
		                                                  qtkit_name_filter(tr("Pictures (*.png *.jpg *.jpeg *.webp *.gif *.heic *.bmp)")));
		if (!path.isEmpty())
			(void)set_picture(path);
	});
	connect(m_picture_clear, &QPushButton::clicked, [this]() { (void)clear_picture(); });
	col->addLayout(cards);
	col->addWidget(m_card_row);
	/* A GROUP'S CODE, sec 2270, comes the way a card does, and is another thing: shown here
	 * once one is pasted or scanned. */
	m_join = new fzn_group_join_view(ask, ask_ctx, this);
	m_join->hide();
	m_join->on_joined([this](const QString &group) {
		if (m_group_joined)
			m_group_joined(group);
	});
	col->addWidget(m_join);
	/* MY CARD AS A CODE TO SCAN (sec 1555), shown with Copy my card. */
	m_card_qr = new fzn_qr_view(this);
	m_card_qr->setAccessibleName(tr("Your card as a code to scan"));
	m_card_qr->hide();
	col->addWidget(m_card_qr);
	/* WHERE THIS HOST IS REACHED, offered when the card is refused for
	 * want of it (sec 1539): one row, a choice and a button. */
	m_address_row = new fzn_own_address_row(m_rpc, [this](const QString &typed) { (void)use_typed_address(typed); }, this);
	col->addWidget(m_address_row);
	/* WHAT THE CHOSEN CONTACT SEES OF YOU, set here (sec 1557). */
	{
		auto *share_row = new qtkit_flow_layout(nullptr, 0, -1, -1);
		m_precision = new fzn_combo_box(this);
		m_precision->addItem(tr("Exactly"));
		m_precision->addItem(tr("To about 1 km"));
		m_precision->addItem(tr("To about 10 km"));
		m_precision->setAccessibleName(tr("How exactly they see your location"));
		m_share = new QPushButton(tr("Share my location"), this);
		m_unshare = new QPushButton(tr("Stop sharing"), this);
		/* WHOSE IT IS, said above it (sec 1800): the three acted on the
		 * contact chosen far up the list, and nothing near them named it. */
		m_share_whom = fzn_plain_label(this);
		m_share_whom->setWordWrap(true);
		/* TWO LINES, so a 320 px screen holds them (sec 1503). */
		share_row->addWidget(m_share);
		share_row->addWidget(m_unshare);
		col->addWidget(m_share_whom);
		col->addWidget(m_precision);
		col->addLayout(share_row);
		connect(m_share, &QPushButton::clicked, [this]() { (void)share_location(m_precision->currentIndex()); });
		connect(m_unshare, &QPushButton::clicked, [this]() { (void)stop_sharing(); });
		m_share_whom->hide();
		m_precision->hide();
		m_share->hide();
		m_unshare->hide();
	}
	col->addWidget(m_shared);
	col->addWidget(m_status);
	col->addWidget(m_met_button, 0, Qt::AlignLeft);

	connect(m_contacts, &QTableWidget::currentCellChanged,
	        [this](int r, int, int, int) { select_contact(r); });
	connect(m_requests, &QTableWidget::currentCellChanged,
	        [this](int r, int, int, int) { select_request(r); });
	/* A SCREEN READER CHOOSES TOO, sec 1423: its double tap only selects. */
	qtkit_choose_by_screen_reader(m_contacts, nullptr);
	qtkit_choose_by_screen_reader(m_requests, nullptr);
	connect(m_approve, &QPushButton::clicked, [this]() { approve(); });
	/* THE NAME TYPED (sec 1553): Approve follows it, and Enter does what
	 * the choice offers -- approves a request, renames a contact. */
	connect(m_name, &QLineEdit::textChanged, [this](const QString &) { approve_state(); });
	qtkit_enter_key(m_name, Qt::EnterKeyDone);
	connect(m_name, &QLineEdit::returnPressed, [this]() {
		const int request = m_requests->currentRow();
		if (request >= 0 && request < m_keys->request.size())
			(void)approve();
		else if (m_contacts->currentRow() >= 0)
			(void)rename();
	});
	/* ONE-WAY ACTS ASKED BY PRESSING AGAIN (sec 1515), armed for the row's
	 * key and said by the row's name (sec 2025): armed by the name typed,
	 * Remove asked about one name and removed the row's, and two requests
	 * giving no name shared one arming. */
	connect(m_reject, &QPushButton::clicked, [this]() {
		const int row = m_requests->currentRow();
		if (row < 0 || row >= m_keys->request.size() || !m_requests->item(row, 0))
			return;
		const QString proposed = m_requests->item(row, 0)->text();
		const QString key = QString::fromLatin1(m_keys->request.at(row).toHex());
		if (m_again.confirmed(QStringLiteral("reject ") + key))
			reject();
		else if (proposed == tr("(no name given)"))
			say(tr("Press Reject again to turn away the request that gives no name, key %1.").arg(key.left(16)));
		else
			say(tr("Press Reject again to turn away %1's request.").arg(fzn_own_way(proposed)));
	});
	connect(m_block_request, &QPushButton::clicked, [this]() {
		const int row = m_requests->currentRow();
		if (row < 0 || row >= m_keys->request.size())
			return;
		const QString key = QString::fromLatin1(m_keys->request.at(row).toHex());
		if (m_again.confirmed(QStringLiteral("block ") + key))
			(void)block_request();
		else
			say(tr("Press Block again to block %1: nothing they ask will reach you, and they are not told.").arg(fzn_own_way(asker(row))));
	});
	connect(m_block_contact, &QPushButton::clicked, [this]() {
		const int row = m_contacts->currentRow();
		if (row < 0 || row >= m_keys->contact.size() || !m_contacts->item(row, 0))
			return;
		if (m_again.confirmed(QStringLiteral("block ") + QString::fromLatin1(m_keys->contact.at(row).toHex())))
			(void)block_contact();
		else
			say(tr("Press Block again to remove %1 and block them: nothing they ask will reach you, and they are not told.")
			            .arg(fzn_own_way(m_contacts->item(row, 0)->text())));
	});
	connect(m_rename, &QPushButton::clicked, [this]() { rename(); });
	connect(m_remove, &QPushButton::clicked, [this]() {
		const int row = m_contacts->currentRow();
		if (row < 0 || row >= m_keys->contact.size() || !m_contacts->item(row, 0))
			return;
		const QString who = m_contacts->item(row, 0)->text();
		if (m_again.confirmed(QStringLiteral("remove ") + QString::fromLatin1(m_keys->contact.at(row).toHex())))
			remove();
		else
			/* AND HOW TO UNDO IT (sec 1555), fuzzypickles' 0955Z item 4. */
			say(tr("Press Remove again to remove %1 as a contact; they are not told, and you can add them "
			       "back right after.")
			            .arg(fzn_own_way(who)));
	});
	connect(m_ask_again, &QPushButton::clicked, [this]() { (void)ask_again(); });
	connect(m_put_back, &QPushButton::clicked, [this]() { (void)put_back(); });
	connect(m_refresh, &QPushButton::clicked, [this]() { refresh(); });
	connect(m_my_card, &QPushButton::clicked, [this]() {
		(void)show_card(tr("Your card is copied: send it to whom you want as a contact."));
	});
	connect(m_add, &QPushButton::clicked, [this]() {
		m_card_row->show();
		if (m_card_self->text().isEmpty())
			m_card_self->setText(m_faces->my_name());
		fzn_type_here(m_card);
	});
	select_contact(-1);
	/* AN ACT's ANSWER UNDER THE ACT, sec 1731. */
	fzn_answer_near(this, m_status);
	fzn_tab_as_read(this);
}

fzn_contacts_view::~fzn_contacts_view()
{
	delete m_camera;
	delete m_reader;
	delete m_aside;
	delete m_faces;
	delete m_with;
	delete m_giving;
	delete m_keys;
	delete m_rpc;
}

/* WHAT AN ACT CAME TO, said and told the host's log (sec 1553), as the
 * conversations list says it (sec 1508): a host that hides or replaces
 * this status line still hears it. */
void fzn_contacts_view::say(const QString &line)
{
	m_status->setText(line);
	if (m_log && !line.isEmpty())
		m_log(line);
}

void fzn_contacts_view::on_log(std::function<void(const QString &line)> log) { m_log = std::move(log); }

static QString failed_words(const fzn_gui_rpc *r)
{
	return QString::fromUtf8(fzn_gui_rpc_silent(r));
}

QString fzn_contacts_view::my_card()
{
	fzn_rpc_card_show_resp_t out;

	if (fzn_rpc_card_show(&m_rpc->c, nullptr, 0u, &out) != FZN_RPC_OK) {
		const QString refused = QString::fromUtf8(fzn_gui_rpc_silent(m_rpc));
		if (!offer_addresses(refused, tr("Your card needs where this device is reached."), nullptr))
			say(refused);
		return QString();
	}
	m_address_row->hide();
	return QString::fromUtf8((const char *)out.card_blob, (int)out.card_blob_len);
}

/* THE CARD MADE, copied and drawn: a phone's camera reads it (sec 1555). By the button, and
 * after an address was chosen for it, which left it undrawn until sec 2208. */
bool fzn_contacts_view::show_card(const QString &said)
{
	const QString card = my_card();

	if (card.isEmpty())
		return false;
	QGuiApplication::clipboard()->setText(card);
	m_card_qr->show_text(card, FZN_QR_LEVEL_M);
	m_card_qr->setVisible(m_card_qr->has_code());
	/* AN ADDRESS THIS DEVICE HAS LEFT, sec 2208: the card made again once one it has is chosen. */
	const QString left = m_address_row->left();
	m_address_then = nullptr;
	say(left.isEmpty() ? said : said + QLatin1Char(' ') + left);
	return true;
}

/* AN ACT REFUSED FOR WANT OF AN ADDRESS (the node's "no card: this host has no address"),
 * and `then` done once one is written: the card shown, or the friend asked, whose request
 * carries where this device is reached as much as a card does. */
bool fzn_contacts_view::offer_addresses(const QString &refused, const QString &lead, std::function<bool()> then)
{
	if (!fzn_own_address_row::wanted(refused))
		return false;
	m_address_then = std::move(then);
	say(m_address_row->offer(lead));
	return true;
}

QString fzn_contacts_view::contact_detail(int row) const
{
	if (row < 0 || row >= m_keys->contact.size() || !m_contacts->item(row, 0))
		return QString();
	const QTableWidgetItem *item = m_contacts->item(row, 0);
	const QString address = item->data(Qt::UserRole).toString();
	const int sees = item->data(Qt::UserRole + 1).toInt();
	const QString hex = QString::fromLatin1(m_keys->contact.at(row).toHex());
	QStringList groups;

	for (int i = 0; i < hex.size(); i += 4)
		groups << hex.mid(i, 4);
	const quint64 checked = m_keys->checked.value(m_keys->contact.at(row));
	const QString where = address.isEmpty() ? tr("No address known") : tr("Reached at %1").arg(address);
	const QString location = sees < 0  ? tr("may or may not see your location: that could not be read")
	                         : sees == 0 ? tr("does not see your location")
	                         : sees == 1 + FZN_RPC_LOCATION_PRECISION_COARSE ? tr("sees your location to about 1 km")
	                         : sees == 1 + FZN_RPC_LOCATION_PRECISION_REGION ? tr("sees your location to about 10 km")
	                                                                         : tr("sees your location exactly");
	return tr("%1. Their key: %2. %3 %4.")
	               .arg(where, groups.join(QLatin1Char(' ')), item->text(), location)
	       + (checked ? QLatin1Char(' ')
	                            + tr("Checked on %1.").arg(QDateTime::fromSecsSinceEpoch((qint64)checked).toString(QStringLiteral("yyyy-MM-dd")))
	                  : QString());
}

bool fzn_contacts_view::open_check(bool on)
{
	const int row = m_contacts->currentRow();
	const bool shown = on && row >= 0 && row < m_keys->contact.size() && m_contacts->item(row, 0);

	m_check_open->setChecked(shown);
	m_check->setVisible(shown);
	return m_check->show_for(shown ? QString::fromLatin1(m_keys->contact.at(row).toHex()) : QString(),
	                         shown ? m_contacts->item(row, 0)->text() : QString());
}

bool fzn_contacts_view::share_location(int precision) { return set_share(true, precision); }

bool fzn_contacts_view::stop_sharing() { return set_share(false, 0); }

bool fzn_contacts_view::set_share(bool on, int precision)
{
	const int row = m_contacts->currentRow();
	int siblings = 0;

	if (row < 0 || row >= m_keys->contact.size() || m_keys->state.at(row) != FZN_RPC_CONTACT_ACTIVE
	    || precision < 0 || precision > FZN_RPC_LOCATION_PRECISION_MAX)
		return false;
	const QString name = m_contacts->item(row, 0)->text();
	/* BY THE KEY OF THE ROW, drawn when its name was theirs. */
	const QByteArray key = m_keys->contact.at(row), who = fzn_gui_who(key, false, name);
	if (fzn_rpc_location_share(&m_rpc->c, who.constData(), (size_t)who.size(), on ? 1 : 0, (uint8_t)precision,
	                           &siblings)
	    != FZN_RPC_OK) {
		say(fzn_gui_by_name(failed_words(m_rpc), key, name));
		return false;
	}
	/* READ BACK, not assumed (sec 1556's reason): the refresh asks the node
	 * who sees what, and the detail says it. */
	refresh();
	/* HELD HERE ALONE, sec 2028: a device that may not write the estate's
	 * settings changes only its own share, and the others go on serving it. */
	if (!siblings)
		say(fzn_share_here_only_words(name, on));
	else
		say(on ? tr("%1 sees your location now, %2.").arg(fzn_own_way(name), m_precision->itemText(precision).toLower())
		       : tr("%1 no longer sees your location.").arg(fzn_own_way(name)));
	return true;
}

int fzn_contacts_view::add_cards(const QString &text)
{
	static const QString prefix = QStringLiteral("FZC1:");
	/* SPLIT ON THE PREFIX, not on spaces: a card may come wrapped, and its
	 * base32 holds no colon, so FZC1: begins a card and nothing else. */
	const QString flat = text.simplified().remove(QLatin1Char(' '));
	QStringList cards;
	if (fzn_group_join_view::is_code(flat))
		return look_at_group(flat) ? 1 : 0;
	int asked = 0, refused = 0;
	QString last_refusal;

	for (int at = flat.indexOf(prefix); at >= 0;) {
		const int next = flat.indexOf(prefix, at + prefix.size());
		cards << flat.mid(at, next < 0 ? -1 : next - at);
		at = next;
	}
	if (cards.size() <= 1)
		return add_contact(text, m_card_name->text()) ? 1 : 0;
	for (const QString &card : cards) {
		if (add_contact(card, QString())) {
			asked++;
		} else if (!m_address_row->isHidden()) {
			/* NONE CAN BE ASKED until this device has an address: all of them then. */
			m_address_then = [this, text]() { return add_cards(text) > 0; };
			return asked;
		} else {
			refused++;
			last_refusal = status();
		}
	}
	say(refused ? tr("Asked %1 of %2 cards to be contacts; the last refused: %3")
	                      .arg(asked)
	                      .arg(cards.size())
	                      .arg(last_refusal)
	            : tr("Asked all %1 cards to be contacts; they answer from their requests.").arg(asked));
	return asked;
}

bool fzn_contacts_view::scan_frame(const QImage &frame)
{
	if (!fzn_qr_frame_reader::built()) {
		say(tr("This build cannot read a code from a picture. Paste the card instead."));
		return false;
	}
	const QByteArray text = m_reader->read(frame, 4400u);
	/* THE SAME CARD AGAIN is the frames after the one read: asked once. */
	if (text.isEmpty() || text == m_scanned)
		return false;
	m_scanned = text;
	if (fzn_group_join_view::is_code(QString::fromLatin1(text))) {
		stop_camera();
		close_card();
		return look_at_group(QString::fromLatin1(text));
	}
	if (!text.startsWith("FZC1:")) {
		say(tr("That code is not a card. Scan the code under Copy my card on their screen."));
		return false;
	}
	/* THE CARD READ, THE CAMERA DONE (fuzzypickles' Android walk, item
	 * 1): stopped only when the ask succeeded, it ran on unseen behind
	 * every other page whenever the card was refused -- for want of a
	 * name, the usual case -- its light lit and nothing to stop it. */
	stop_camera();
	m_card->setText(QString::fromLatin1(text));
	if (!add_contact(m_card->text(), m_card_name->text()))
		return false;
	close_card();
	offer_met();
	return true;
}

/* READ OFF A SCREEN, a card is theirs only where they held it: a picture of one that was sent
 * reads the same to the camera, so a person says which it was, and nothing is taken for granted. */
void fzn_contacts_view::offer_met()
{
	if (m_added.size() != 32)
		return;
	m_met = m_added;
	m_met_name = m_added_name;
	m_met_button->setText(tr("%1 showed it to me").arg(fzn_own_way(m_met_name)));
	m_met_button->show();
	say(tr("Asked %1 to be a contact; they answer from their requests. If they are beside you and held out their own screen, say so, "
	       "and they count as checked.").arg(fzn_own_way(m_met_name)));
}

bool fzn_contacts_view::met_offered() const { return !m_met_button->isHidden(); }

bool fzn_contacts_view::say_met()
{
	const QByteArray who = m_met.toHex();

	if (!met_offered() || who.size() != 64)
		return false;
	if (fzn_rpc_contact_checked_set(&m_rpc->c, who.constData(), (size_t)who.size(), 1, nullptr) != FZN_RPC_OK) {
		say(failed_words(m_rpc));
		return false;
	}
	m_met_button->hide();
	refresh();
	say(tr("%1 is checked: their card came from their own hand. Your other devices know it too.").arg(fzn_own_way(m_met_name)));
	return true;
}

/* THE CARD PUT AWAY, with what its person was to be called: left in the field, a name given to one and
 * cancelled was given to whoever's card came next. */
void fzn_contacts_view::close_card()
{
	m_card->clear();
	m_card_name->clear();
	m_card_row->hide();
}

bool fzn_contacts_view::look_at_group(const QString &code)
{
	m_join->show();
	(void)m_join->refresh();
	return m_join->look(code);
}

/* WHY THE CAMERA WILL NOT SCAN, and the way on where it was refused. */
void fzn_contacts_view::camera_trouble()
{
	say(m_camera->why());
	m_allow_camera->setVisible(m_camera->refused() && fzn_can_allow());
}

bool fzn_contacts_view::allow_camera_offered() const { return !m_allow_camera->isHidden(); }

void fzn_contacts_view::stop_camera()
{
	m_camera->stop();
	m_scan_card->setText(tr("Scan"));
	m_viewfinder->clear();
	m_viewfinder->hide();
}

void fzn_contacts_view::camera_frame(const QImage &frame)
{
	if (frame.isNull())
		return;
	/* NO TALLER THAN A THIRD OF THE VIEW, as wide as the card line: the
	 * card's code fills enough of it to aim by. A front camera's picture
	 * mirrored, as a mirror is (sec 1491). */
	const int across = m_card->width() > 0 ? m_card->width() : 240;
	const int down = height() > 0 ? height() / 3 : 240;
	const QImage seen = m_camera->front() ? frame.mirrored(true, false) : frame;
	m_viewfinder->setPixmap(QPixmap::fromImage(
	        seen.scaled(QSize(across, down > 80 ? down : 80), Qt::KeepAspectRatio, Qt::FastTransformation)));
	m_viewfinder->show();
	(void)scan_frame(frame);
}

bool fzn_contacts_view::viewfinder_shown() const { return !m_viewfinder->isHidden(); }

/* THE PAGE PUT AWAY, THE CAMERA WITH IT (fuzzypickles' Android walk, item
 * 1): nobody scans a card on a page they cannot see. */
void fzn_contacts_view::hideEvent(QHideEvent *event)
{
	stop_camera();
	QWidget::hideEvent(event);
}

bool fzn_contacts_view::camera_running() const { return m_camera->running(); }

bool fzn_contacts_view::card_drawn() const { return m_card_qr->has_code(); }

QString fzn_contacts_view::request_detail(int row) const
{
	if (row < 0 || row >= m_keys->request.size() || !m_requests->item(row, 0))
		return QString();
	const qint64 at = (qint64)m_requests->item(row, 0)->data(Qt::UserRole).toULongLong();
	const qint64 waited = at ? QDateTime::currentSecsSinceEpoch() - at : -1;
	const QString hex = QString::fromLatin1(m_keys->request.at(row).toHex());
	QStringList groups;
	QString when;

	for (int i = 0; i < hex.size(); i += 4)
		groups << hex.mid(i, 4);
	if (waited < 0)
		when = tr("Asked at a time not known");
	else if (waited < 3600)
		when = tr("Asked %1 ago").arg(fzn_count_words(waited / 60, "minute", "minutes"));
	else if (waited < 86400)
		when = tr("Asked %1 ago").arg(fzn_count_words(waited / 3600, "hour", "hours"));
	else
		when = tr("Asked %1 ago").arg(fzn_count_words(waited / 86400, "day", "days"));
	const QTableWidgetItem *cell = m_requests->item(row, 2);
	const QString from = cell ? cell->data(Qt::UserRole).toString() : QString();
	const QString said = tr("%1%2. Their key: %3").arg(when, from.isEmpty() ? QString() : tr(" from %1").arg(fzn_own_way(from)),
	                                                    groups.join(QLatin1Char(' ')));
	QStringList all(said);
	/* WHO THEY MAY BE, sec 2266: a request sent from a group comes from a key nobody gave this
	 * user, and the groups the two are in are all there is to know them by. */
	const QStringList with = m_keys->with.value(m_keys->request.at(row));
	if (!with.isEmpty())
		all << tr("They are in %1 with you.").arg(with.join(tr(", ")));
	/* BROUGHT BY A CONTACT, sec 2284, who says that they introduced them. */
	const QByteArray by = m_keys->by.value(m_keys->request.at(row));
	const int brought = by.isEmpty() ? -1 : (int)m_keys->contact.indexOf(by);
	if (brought >= 0 && m_contacts->item(brought, 0))
		all << tr("%1 introduced them to you.").arg(fzn_own_way(m_contacts->item(brought, 0)->text()));
	/* THEY SAY YOU ARE CONTACTS ALREADY, sec 2192: how that can be, and that it is no proof. */
	if (cell && cell->data(Qt::UserRole + 2).toInt())
		all << tr("They say that you are contacts already. That can be so where this device came back from a backup "
		          "made before you added them. Nothing here shows it: compare their key with them before you approve.");
	/* ON ITS CARD'S WORD, sec 2009: what approving it would and would not do. */
	if (cell && cell->data(Qt::UserRole + 1).toInt())
		all << tr("The device that asked is not yet shown to be theirs: approving lets the person in, "
		          "and the device is used only once their other devices vouch for it.");
	return all.join(QLatin1Char(' '));
}

QStringList fzn_contacts_view::card_addresses() const
{
	return m_address_row->offered();
}

bool fzn_contacts_view::use_card_address(int row)
{
	return use_typed_address(m_address_row->at(row));
}

void fzn_contacts_view::set_badge(std::function<QString(const QString &name, bool *stale)> badge)
{
	m_badge = std::move(badge);
}

bool fzn_contacts_view::use_typed_address(const QString &typed)
{
	const QString why = m_address_row->write(typed);
	const std::function<bool()> then = std::exchange(m_address_then, nullptr);

	if (!why.isEmpty()) {
		m_address_then = then;
		say(why);
		return false;
	}
	return then ? then()
	            : show_card(tr("Your card carries %1 and is copied: send it to whom you want as a contact.").arg(typed.trimmed()));
}

void fzn_contacts_view::name_allowed(std::function<QString(const QString &name)> veto) { m_veto = std::move(veto); }

/* THE HOST'S RULE FOR A NAME, asked before it is used (sec 1550): a
 * non-empty answer is the refusal, said. */
bool fzn_contacts_view::vetoed(const QString &name)
{
	const QString why = m_veto ? m_veto(name) : QString();
	if (why.isEmpty())
		return false;
	say(why);
	return true;
}

bool fzn_contacts_view::offer_card(const QString &card, const QString &said)
{
	const QString flat = card.simplified().remove(QLatin1Char(' '));
	const QByteArray text = flat.toUtf8();
	char offered[FZN_RPC_PEER_NAME_MAX + 1], where[FZN_RPC_PEER_ADDRESS_MAX + 1];
	const QString first = said.isEmpty() ? QString() : said + QLatin1Char(' ');

	m_card->setText(flat);
	m_card_row->show();
	if (m_card_self->text().isEmpty())
		m_card_self->setText(m_faces->my_name());
	/* READ HERE, not asked: the card's shape and the name it offers, its
	 * signature by the node only when Ask sends it. */
	if (fzn_rpc_node_card_read(text.constData(), (size_t)text.size(), offered, sizeof(offered), where,
	                           sizeof(where))
	    != FZN_RPC_OK) {
		fzn_type_here(m_card);
		say(first + tr("That is not a fuzznet card: it begins FZC1:."));
		return false;
	}
	m_ask_card->setFocus();
	say(first + (offered[0] ? tr("%1's card: press Ask to ask them to be a contact.").arg(fzn_own_way(QString::fromUtf8(offered)))
	                        : tr("A card that offers no name: name them, then press Ask.")));
	return true;
}

bool fzn_contacts_view::add_contact(const QString &card, const QString &name)
{
	const QByteArray text = card.simplified().remove(QLatin1Char(' ')).toUtf8();
	char offered[FZN_RPC_PEER_NAME_MAX + 1], where[FZN_RPC_PEER_ADDRESS_MAX + 1];
	fzn_rpc_peer_request_send_resp_t out;

	/* THE ONE BEFORE IS NOT ASKED ABOUT UNDER THIS ONE'S ANSWER, a refusal too. */
	m_met_button->hide();
	m_added.clear();
	/* READ FIRST, for the name it offers: a card's shape checked here,
	 * its signature by the node when it is added. */
	if (fzn_rpc_node_card_read(text.constData(), (size_t)text.size(), offered, sizeof(offered), where,
	                           sizeof(where))
	    != FZN_RPC_OK) {
		/* THE CARD TO MEND, not Ask: the focus left on Ask after this
		 * refusal (fuzzypickles' walk, 20261224T0251Z). */
		if (m_card_row->isVisibleTo(this)) {
			fzn_type_here(m_card);
			m_card->selectAll();
		}
		say(tr("That is not a fuzznet card: it begins FZC1:."));
		return false;
	}
	const QByteArray local = (name.trimmed().isEmpty() ? QString::fromUtf8(offered) : name.trimmed()).toUtf8();
	if (local.isEmpty()) {
		if (m_card_row->isVisibleTo(this))
			fzn_type_here(m_card_name);
		say(tr("Name the contact: their card offers no name."));
		return false;
	}
	const QByteArray own = m_card_self->text().trimmed().toUtf8();
	if (vetoed(QString::fromUtf8(local)))
		return false;
	if (fzn_rpc_peer_request_send(&m_rpc->c, (const uint8_t *)text.constData(), (size_t)text.size(),
	                              local.constData(), (size_t)local.size(), own.isEmpty() ? nullptr : own.constData(), (size_t)own.size(), &out)
	    != FZN_RPC_OK) {
		const QString refused = QString::fromUtf8(fzn_gui_rpc_silent(m_rpc));
		if (!offer_addresses(refused, tr("To answer, %1 needs where this device is reached.").arg(fzn_own_way(QString::fromUtf8(local))),
		                     [this, card, name]() { return add_contact(card, name); }))
			say(refused);
		return false;
	}
	m_address_row->hide();
	m_added = QByteArray((const char *)out.target_host_pubkey, 32); /* the card's person, whatever its name says */
	m_added_name = QString::fromUtf8(local);
	m_card_name->clear(); /* the last one's; the name this user gives stays */
	refresh();
	say(tr("Asked %1 to be a contact; they answer from their requests.").arg(fzn_own_way(QString::fromUtf8(local))));
	return true;
}

bool fzn_contacts_view::refresh()
{
	fzn_rpc_peer_list_resp_t list;
	auto *pending = new fzn_rpc_peer_request_list_resp_t;
	fzn_keep_answer answer(m_status);

	m_faces->look();
	/* NOTHING MOVES UNDER A FINGER, sec 1989: the rows are filled in
	 * place, so a contact added above the one pressed put another under
	 * the finger before it was let go. The refill waits for the release,
	 * and is done then. */
	if (m_refill && m_refill->held()) {
		m_refill->ask();
		delete pending;
		answer.restore();
		return true;
	}
	memset(&list, 0, sizeof list);
	if (fzn_rpc_peer_list(&m_rpc->c, &list) != FZN_RPC_OK
	    || fzn_rpc_peer_request_list(&m_rpc->c, pending) != FZN_RPC_OK) {
		free(list.entries);
		delete pending;
		say(failed_words(m_rpc));
		fzn_keep_answer::said(m_status);
		return m_rpc->c.answered;
	}
	/* THE PERSON'S PLACE AND THEIR LAST ANSWER, kept across the refill
	 * (sec 1225). */
	fzn_keep_place contact_place(m_contacts, 1), request_place(m_requests, 1);
	/* WHO SEES THIS USER'S LOCATION, read back (sec 1556): a listing of
	 * its own, which the contacts listing does not carry -- and, unread,
	 * said so rather than as nobody (sec 2024). */
	const bool granted_read = fzn_rpc_peer_shares(&m_rpc->c, &list) == FZN_RPC_OK;
	/* AND WHO IS CHECKED; a node of before that is asked in vain and nobody is. */
	m_keys->checked.clear();
	(void)fzn_rpc_contacts_checked(&m_rpc->c, checked_kept, &m_keys->checked);
	/* WHOM THIS USER ASKED AND WHO HAS NOT ANSWERED (fuzzypickles' Android
	 * walk, item 5): an empty State read as one who had approved, and the
	 * person waiting could not tell they wait. A node of before it says
	 * nothing, and nobody waits. */
	QHash<QByteArray, quint64> asked;
	bool asked_read = false;
	{
		fzn_rpc_contact_asked_list_resp_t waiting;
		memset(&waiting, 0, sizeof waiting);
		asked_read = fzn_rpc_contact_asked_list(&m_rpc->c, &waiting) == FZN_RPC_OK;
		if (asked_read)
			for (size_t i = 0; i < waiting.count; i++)
				asked.insert(QByteArray((const char *)waiting.entries[i].root_pubkey, 32), waiting.entries[i].expires_at);
		fzn_rpc_contact_asked_list_release(&waiting);
	}
	const quint64 now_s = (quint64)QDateTime::currentSecsSinceEpoch();
	m_keys->unheard.clear();
	QStringList answered; /* waited for at the last look, and contacts now */
	m_contacts->setRowCount((int)list.count);
	m_keys->contact.clear();
	m_keys->state.clear();
	for (size_t i = 0; i < list.count; i++) {
		const fzn_rpc_peer_list_entry_t *p = &list.entries[i];
		m_contacts->setItem((int)i, 0, new QTableWidgetItem(QString::fromUtf8(p->name, (int)p->name_len)));
		/* FOR WHAT A CONTACT'S CHOICE SAYS (sec 1556). */
		m_contacts->item((int)i, 0)->setData(Qt::UserRole, QString::fromUtf8(p->address, (int)p->address_len));
		m_contacts->item((int)i, 0)->setData(Qt::UserRole + 1, !granted_read ? -1
		                                                       : p->share_location ? 1 + (int)p->share_precision
		                                                                           : 0);
		m_contacts->setItem((int)i, 1, new QTableWidgetItem(short_key(p->root_pubkey)));
		/* THE HOST'S BADGE beside the standing (sec 1561), dimmed when stale. */
		{
			const QString name = QString::fromUtf8(p->name, (int)p->name_len);
			bool stale = false;
			const QString badge = m_badge && p->state == FZN_RPC_CONTACT_ACTIVE ? m_badge(name, &stale) : QString();
			QString said = state_words(p->state);
			const QByteArray root((const char *)p->root_pubkey, 32);
			if (asked_read && said.isEmpty() && m_keys->waiting.contains(root) && !asked.contains(root))
				answered.append(name);
			if (said.isEmpty() && asked.contains(root)) {
				if (asked.value(root) && asked.value(root) < now_s)
					m_keys->unheard.insert(root);
				said = m_keys->unheard.contains(root) ? tr("Asked; no answer came") : tr("Asked; waiting for them to answer");
			}
			if (!badge.isEmpty())
				said += (said.isEmpty() ? QString() : QStringLiteral(" -- ")) + badge;
			auto *cell = new QTableWidgetItem(said);
			if (!badge.isEmpty() && stale)
				cell->setForeground(fzn_dim(palette()));
			m_contacts->setItem((int)i, 2, cell);
		}
		m_keys->contact.append(QByteArray((const char *)p->root_pubkey, 32));
		m_keys->state.append(p->state);
	}
	draw_faces();
	m_requests->setRowCount((int)pending->count);
	m_requests_box->setVisible(pending->count > 0);
	m_answer_row->setVisible(pending->count > 0);
	m_keys->request.clear();
	for (size_t i = 0; i < pending->count; i++) {
		const fzn_rpc_pending_request_entry_t *r = &pending->entries[i];
		QString proposed = r->proposed_display_name_len
		                           ? QString::fromUtf8(r->proposed_display_name,
		                                               (int)r->proposed_display_name_len)
		                           : tr("(no name given)");
		m_requests->setItem((int)i, 0, new QTableWidgetItem(proposed));
		/* WHEN IT CAME, for what a request's choice says (sec 1546). */
		m_requests->item((int)i, 0)->setData(Qt::UserRole, (qulonglong)r->received_at);
		m_requests->setItem((int)i, 1, new QTableWidgetItem(short_key(r->requester_host_pubkey)));
		/* A DEVICE NOT YET SHOWN TO BE THEIRS, sec 2009: its card's word alone says
		 * whose it is, until the asker's other devices vouch for it -- said beside
		 * the request, the address kept apart for what is said on choosing it. */
		{
			const QString from = QString::fromUtf8(r->address, (int)r->address_len);
			const QString whose = !r->on_word      ? from
			                      : from.isEmpty() ? tr("Not yet shown to be theirs")
			                                       : tr("%1 -- not yet shown to be theirs").arg(fzn_own_way(from));
			/* THEY SAY YOU ARE CONTACTS ALREADY, sec 2192: their word, and said as that. */
			auto *cell = new QTableWidgetItem(!r->knows         ? whose
			                                  : whose.isEmpty() ? tr("Says they know you")
			                                                    : tr("%1 -- says they know you").arg(whose));
			cell->setData(Qt::UserRole + 2, r->knows ? 1 : 0);
			cell->setData(Qt::UserRole, from);
			cell->setData(Qt::UserRole + 1, r->on_word ? 1 : 0);
			if (r->on_word)
				cell->setToolTip(tr("Their card says this device is theirs, and none of their other "
				                    "devices has shown it yet."));
			m_requests->setItem((int)i, 2, cell);
		}
		m_keys->request.append(QByteArray((const char *)r->requester_host_pubkey, 32));
	}
	read_groups_with();
	show_put_back();
	m_blocked->refresh();
	free(list.entries);
	say(list.count || pending->count ? QString() : tr("No contacts yet."));
	delete pending;
	if (asked_read)
		m_keys->waiting = QSet<QByteArray>(asked.keyBegin(), asked.keyEnd());
	/* One table's row is chosen at a time; whichever was, is again. */
	const int contact = contact_place.restore(), request = request_place.restore();
	if (request >= 0)
		select_request(request);
	else
		select_contact(contact);
	answer.restore();
	/* THEY SAID YES, sec 2208: over the last answer, as "asked, they answer from their
	 * requests" would stand on beside a contact already made. */
	if (!answered.isEmpty())
		say(answered.size() == 1 ? tr("%1 said yes: you are contacts now.").arg(fzn_own_way(answered.first()))
		                         : tr("These said yes, and are contacts now: %1.").arg(fzn_own_ways(answered).join(QStringLiteral(", "))));
	return true;
}

bool fzn_contacts_view::select_key(const QByteArray &key)
{
	const int row = key.size() == 32 ? (int)m_keys->contact.indexOf(key) : -1;

	if (row < 0)
		return false;
	select_contact(row);
	m_contacts->scrollToItem(m_contacts->item(row, 0));
	return m_contacts->currentRow() == row;
}

void fzn_contacts_view::select_contact(int row)
{
	bool chosen = row >= 0 && row < m_keys->contact.size();
	/* NOTHING CHOSEN CLEARS THE ROW TOO: an act reads the current row, and a
	 * refresh no longer clears it (sec 1225). */
	if (!chosen && m_contacts->currentRow() >= 0) {
		m_contacts->clearSelection();
		m_contacts->setCurrentCell(-1, -1);
	}
	if (chosen) {
		m_requests->clearSelection();
		m_requests->setCurrentCell(-1, -1);
		if (m_contacts->currentRow() != row)
			m_contacts->setCurrentCell(row, 0);
		const QString key = QStringLiteral("c") + m_keys->contact.at(row).toHex();
		if (key != m_name_for) {
			m_name->setText(m_contacts->item(row, 0)->text());
			/* WHO THEY ARE, AND WHAT THEY SEE OF YOU (sec 1556) --
			 * fuzzypickles' 0955Z item 6. */
			say(contact_detail(row));
		}
		m_name_for = key;
	}
	/* A RENAME ADDS BACK a contact in a state (sec 576): the button says so,
	 * and a contact removed for good is not offered either. */
	uint8_t state = chosen ? m_keys->state.at(row) : (uint8_t)FZN_RPC_CONTACT_ACTIVE;
	m_rename->setText(state == FZN_RPC_CONTACT_SUSPENDED || state == FZN_RPC_CONTACT_ABSENT
	                          ? tr("Add back")
	                          : tr("Rename"));
	m_rename->setEnabled(chosen && state != FZN_RPC_CONTACT_RETIRED);
	if (chosen && state == FZN_RPC_CONTACT_ACTIVE) {
		read_shared(m_contacts->item(row, 0)->text(), m_keys->contact.at(row));
	} else {
		m_shared_who.clear();
		m_shared->clear();
	}
	/* THE SHARE ROW FOR AN ACTIVE CONTACT CHOSEN ONLY (sec 1557): shown
	 * always, it pushed the view's own status off an 80x24 terminal. */
	{
		const bool active = chosen && m_keys->state.at(row) == FZN_RPC_CONTACT_ACTIVE;
		if (active)
			m_share_whom->setText(tr("Your location, for %1:").arg(fzn_own_way(m_contacts->item(row, 0)->text())));
		m_share_whom->setVisible(active);
		m_precision->setVisible(active);
		m_share->setVisible(active);
		m_unshare->setVisible(active);
	}
	{
		const bool active = chosen && m_keys->state.at(row) == FZN_RPC_CONTACT_ACTIVE;

		m_check_open->setVisible(active);
		if (!active)
			(void)open_check(false);
		else if (!m_check->isHidden())
			(void)open_check(true);
	}
	m_remove->setEnabled(chosen);
	m_ask_again->setVisible(chosen && m_keys->unheard.contains(m_keys->contact.at(row)));
	m_block_contact->setEnabled(chosen);
	approve_state();
	m_reject->setEnabled(false);
	m_block_request->setEnabled(false);
}

/* NAMED FIRST (sec 1553): Approve waits for a name, as the node would
 * refuse none -- and WHY IT WAITS IS SAID BESIDE IT, sec 2016: the reason
 * was a line at the foot of the view, far below a greyed button, and gone
 * at the next act's answer. */
void fzn_contacts_view::approve_state()
{
	const int row = m_requests->currentRow();
	const bool chosen = row >= 0 && row < m_keys->request.size() && m_requests->item(row, 0);
	const bool named = !m_name->text().trimmed().isEmpty();
	QString why;

	if (chosen && !named)
		why = m_requests->item(row, 0)->text() == tr("(no name given)")
		              ? tr("Their request gives no name: type one in Name to approve them.")
		              : tr("Type a name in Name to approve them.");
	m_approve->setEnabled(chosen && named);
	m_approve->setToolTip(why.isEmpty() ? QString() : fzn_plain_tip(why));
	m_approve_why->setText(why);
	m_approve_why->setVisible(!why.isEmpty());
}

/* THE GROUPS SHARED WITH EACH ASKER, in binary alone and so beside the window: read with every
 * look, as one of them may be newer than the request, and few ask at a time; said on the request chosen where its words stand as they were. */
void fzn_contacts_view::read_groups_with()
{
	const QVector<QByteArray> want = m_keys->request;

	for (const QByteArray &key : m_keys->with.keys())
		if (!m_keys->request.contains(key))
			m_keys->with.remove(key);
	if (want.isEmpty() || m_with->busy())
		return;
	const auto pointed = m_faces->point();
	(void)m_with->start([this, want, pointed](fzn_gui_rpc *rpc) -> std::function<void()> {
		QMap<QByteArray, QStringList> read;
		QMap<QByteArray, QByteArray> by;

		pointed(rpc);
		for (const QByteArray &key : want) {
			fzn_rpc_group_with_t *rows = nullptr;
			size_t n = 0;
			QStringList names;

			if (fzn_rpc_groups_with(&rpc->c, (const uint8_t *)key.constData(), &rows, &n) != FZN_RPC_OK)
				break; /* asked again with the next look */
			for (size_t i = 0; i < n; i++)
				names << QString::fromUtf8(rows[i].name);
			free(rows);
			read.insert(key, names);
			/* AND WHO INTRODUCED THEM, sec 2284; a node that cannot say says nothing. */
			uint8_t root[32];
			int is = 0;
			if (fzn_rpc_meet_by(&rpc->c, (const uint8_t *)key.constData(), root, &is) == FZN_RPC_OK && is)
				by.insert(key, QByteArray((const char *)root, (int)sizeof root));
		}
		return [this, read, by]() {
			const int row = m_requests->currentRow();
			const QString was = request_detail(row);

			for (auto it = read.constBegin(); it != read.constEnd(); ++it)
				m_keys->with.insert(it.key(), it.value());
			m_keys->by = by;
			if (!was.isEmpty() && m_status->text().startsWith(was) && request_detail(row) != was)
				say(request_detail(row) + m_status->text().mid(was.size()));
		};
	});
}

void fzn_contacts_view::select_request(int row)
{
	bool chosen = row >= 0 && row < m_keys->request.size();
	if (!chosen && m_requests->currentRow() >= 0) {
		m_requests->clearSelection();
		m_requests->setCurrentCell(-1, -1);
	}
	if (chosen) {
		m_contacts->clearSelection();
		m_contacts->setCurrentCell(-1, -1);
		if (m_requests->currentRow() != row)
			m_requests->setCurrentCell(row, 0);
		/* THE PROPOSED NAME OFFERED, the person's to keep or change. */
		QString proposed = m_requests->item(row, 0)->text();
		/* FILLED WHEN THE CHOICE CHANGES (sec 1515), not at every poll's
		 * restore, which wiped a half-typed name. */
		const QString key = QStringLiteral("r") + m_keys->request.at(row).toHex();
		if (key != m_name_for) {
			m_name->setText(proposed == tr("(no name given)") ? QString() : proposed);
			/* BEFORE APPROVING, sec 1546: how long it has waited, where it
			 * came from, and the whole key, in groups to read against
			 * the card they were given -- fuzzypickles' 0955Z item 5. */
			/* NO NAME GIVEN: Approve waits for one, and says so here --
			 * a button greyed says nothing of why (fuzzypickles' walk). */
			say(proposed == tr("(no name given)")
			            ? request_detail(row) + QLatin1Char(' ')
			                      + tr("Their request gives no name: type one in Name, and Approve.")
			            : request_detail(row));
		}
		m_name_for = key;
	}
	approve_state();
	m_reject->setEnabled(chosen);
	m_block_request->setEnabled(chosen);
	m_block_contact->setEnabled(false);
	m_rename->setText(tr("Rename"));
	m_rename->setEnabled(false);
	m_remove->setEnabled(false);
	m_ask_again->hide();
}

void fzn_contacts_view::set_name(const QString &name) { m_name->setText(name); }

bool fzn_contacts_view::approve()
{
	int row = m_requests->currentRow();
	if (row < 0 || row >= m_keys->request.size())
		return false;
	QByteArray name = m_name->text().trimmed().toUtf8();
	if (name.isEmpty()) {
		say(tr("Give the new contact a name first."));
		return false;
	}
	if (vetoed(QString::fromUtf8(name)))
		return false;
	fzn_rpc_peer_request_approve_resp_t out;
	if (fzn_rpc_peer_request_approve(&m_rpc->c, (const uint8_t *)m_keys->request.at(row).constData(),
	                                 name.constData(), (size_t)name.size(), &out)
	    != FZN_RPC_OK) {
		say(failed_words(m_rpc));
		return false;
	}
	refresh();
	say(tr("%1 is a contact now.").arg(fzn_own_way(QString::fromUtf8(name))));
	return true;
}

bool fzn_contacts_view::reject()
{
	int row = m_requests->currentRow();
	if (row < 0 || row >= m_keys->request.size())
		return false;
	if (fzn_rpc_peer_request_reject(&m_rpc->c, (const uint8_t *)m_keys->request.at(row).constData())
	    != FZN_RPC_OK) {
		say(failed_words(m_rpc));
		return false;
	}
	refresh();
	/* WHAT THEY LEARN OF IT AND WHAT THEY MAY DO, secs 858 and 2292, which nothing said. */
	say(tr("The request is turned away, on all your devices. They are not told, and may ask again."));
	return true;
}

/* WHO ASKS, as they say, or by key where they say nothing. */
QString fzn_contacts_view::asker(int row) const
{
	const QString proposed = m_requests->item(row, 0) ? m_requests->item(row, 0)->text() : QString();

	return proposed.isEmpty() || proposed == tr("(no name given)") ? QString::fromLatin1(m_keys->request.at(row).left(8).toHex()) : proposed;
}

bool fzn_contacts_view::block_request()
{
	const int row = m_requests->currentRow();

	return row >= 0 && row < m_keys->request.size() && m_blocked->set(m_keys->request.at(row), true, asker(row));
}

bool fzn_contacts_view::block_contact()
{
	const int row = m_contacts->currentRow();

	if (row < 0 || row >= m_keys->contact.size() || !m_contacts->item(row, 0))
		return false;
	m_removed = m_keys->contact.at(row);
	m_removed_name = m_contacts->item(row, 0)->text();
	return m_blocked->set(QByteArray(m_removed), true, m_removed_name);
}

/* OFFERED while they are neither a contact nor blocked. */
void fzn_contacts_view::show_put_back()
{
	m_put_back->setVisible(m_removed.size() == 32 && !m_keys->contact.contains(m_removed) && !m_blocked->people().holds(m_removed));
	m_put_back->setToolTip(m_put_back->isHidden() ? QString() : fzn_plain_tip(tr("%1, whom you removed").arg(fzn_own_way(m_removed_name))));
}

bool fzn_contacts_view::put_back()
{
	const QString name = m_removed_name;
	const QByteArray text = name.toUtf8();

	if (m_removed.size() != 32 || vetoed(name))
		return false;
	if (fzn_rpc_peer_rename(&m_rpc->c, (const uint8_t *)m_removed.constData(), text.constData(), (size_t)text.size()) != FZN_RPC_OK) {
		say(failed_words(m_rpc));
		return false;
	}
	m_removed.clear();
	refresh();
	say(tr("%1 is a contact again.").arg(fzn_own_way(name)));
	return true;
}

bool fzn_contacts_view::ask_again()
{
	const int row = m_contacts->currentRow();

	if (row < 0 || row >= m_keys->contact.size() || !m_contacts->item(row, 0))
		return false;
	const QString name = m_contacts->item(row, 0)->text();
	const QByteArray key = m_keys->contact.at(row), text = name.toUtf8();
	const auto pointed = m_faces->point();

	if (m_giving->busy()) {
		say(tr("What was changed before it is still on its way."));
		return false;
	}
	return m_giving->start([this, name, key, text, pointed](fzn_gui_rpc *rpc) -> std::function<void()> {
		QString why;

		pointed(rpc);
		if (fzn_rpc_ask_again(&rpc->c, (const uint8_t *)key.constData(), text.constData(), (size_t)text.size()) != FZN_RPC_OK)
			why = failed_words(rpc);
		return [this, name, why]() {
			if (why.isEmpty())
				refresh();
			say(why.isEmpty() ? tr("Asked %1 again to be a contact; they answer from their requests.").arg(fzn_own_way(name))
			                  : tr("%1 was not asked again: %2").arg(fzn_own_way(name), why));
		};
	});
}

void fzn_contacts_view::set_card_names(const QString &theirs, const QString &own)
{
	m_card_name->setText(theirs);
	m_card_self->setText(own);
}

bool fzn_contacts_view::rename()
{
	int row = m_contacts->currentRow();
	if (row < 0 || row >= m_keys->contact.size())
		return false;
	uint8_t state = m_keys->state.at(row);
	if (state == FZN_RPC_CONTACT_RETIRED) {
		say(tr("Your hosts removed this contact for good; it is not added back here."));
		return false;
	}
	QByteArray name = m_name->text().trimmed().toUtf8();
	if (name.isEmpty()) {
		say(tr("Type the new name first."));
		return false;
	}
	if (vetoed(QString::fromUtf8(name)))
		return false;
	/* BY KEY, so a name two contacts share is no obstacle (sec 893). For a
	 * contact in a state the same ask adds it back. */
	if (fzn_rpc_peer_rename(&m_rpc->c, (const uint8_t *)m_keys->contact.at(row).constData(),
	                        name.constData(), (size_t)name.size())
	    != FZN_RPC_OK) {
		say(failed_words(m_rpc));
		return false;
	}
	refresh();
	say(state == FZN_RPC_CONTACT_ACTIVE
	                          ? tr("Renamed %1.").arg(fzn_own_way(QString::fromUtf8(name)))
	                          : tr("%1 is a contact again.").arg(fzn_own_way(QString::fromUtf8(name))));
	return true;
}

bool fzn_contacts_view::remove()
{
	int row = m_contacts->currentRow();
	if (row < 0 || row >= m_keys->contact.size())
		return false;
	/* BY THE KEY IT WAS ASKED ABOUT: chosen again once somebody else has the name, it
	 * would remove them. */
	const QString name = m_contacts->item(row, 0)->text();
	const QByteArray key = m_keys->contact.at(row), who = fzn_gui_who(key, false, name);
	if (fzn_rpc_peer_remove(&m_rpc->c, who.constData(), (size_t)who.size()) != FZN_RPC_OK) {
		say(fzn_gui_by_name(failed_words(m_rpc), key, name));
		return false;
	}
	m_removed = key;
	m_removed_name = name;
	refresh();
	say(tr("%1 is removed. Add them back now if you did not mean it: later it takes their card.").arg(fzn_own_way(name)));
	return true;
}

QStringList fzn_contacts_view::contacts() const
{
	QStringList out;
	for (int i = 0; i < m_contacts->rowCount(); i++) {
		QString row = m_contacts->item(i, 0)->text() + QLatin1Char(' ') + m_contacts->item(i, 1)->text();
		if (!m_contacts->item(i, 2)->text().isEmpty())
			row += QLatin1String(" (") + m_contacts->item(i, 2)->text() + QLatin1Char(')');
		out << row;
	}
	return out;
}

QStringList fzn_contacts_view::requests() const
{
	QStringList out;
	for (int i = 0; i < m_requests->rowCount(); i++) {
		QString row = m_requests->item(i, 0)->text() + QLatin1Char(' ') + m_requests->item(i, 1)->text();
		/* AND WHERE IT IS ON ITS CARD'S WORD, sec 2009, as the row says it. */
		if (m_requests->item(i, 2) && m_requests->item(i, 2)->data(Qt::UserRole + 1).toInt())
			row += QLatin1String(" (") + tr("not yet shown to be theirs") + QLatin1Char(')');
		if (m_requests->item(i, 2) && m_requests->item(i, 2)->data(Qt::UserRole + 2).toInt())
			row += QLatin1String(" (") + tr("says they know you") + QLatin1Char(')');
		out << row;
	}
	return out;
}

QString fzn_contacts_view::name() const { return m_name->text(); }
QString fzn_contacts_view::status() const { return m_status->text(); }

QString fzn_contacts_view::shared() const { return m_shared->text(); }

/* WHAT `name` MAY FETCH, by file name -- the first five, named from the
 * library; the rest counted. A node that cannot say leaves the line
 * empty. */
void fzn_contacts_view::read_shared(const QString &name, const QByteArray &key)
{
	const QByteArray who = fzn_gui_who(key, false, name);

	m_shared_name = name;
	if (who != m_shared_who)
		m_shared->clear();
	m_shared_who = who;
	ask_shared();
}

/* OFF THE WINDOW'S THREAD, sec 2202: a question for the files and one for each
 * of five names, at every look with somebody chosen. Of the one chosen now; an
 * answer about another is let go. */
void fzn_contacts_view::ask_shared()
{
	const QByteArray who = m_shared_who;
	const QString name = m_shared_name;

	if (who.isEmpty() || m_aside->busy())
		return;
	(void)m_aside->start([this, who, name](fzn_gui_rpc *rpc) -> std::function<void()> {
		fzn_rpc_root_t *roots = nullptr;
		size_t room = 0, n = 0;
		QStringList files;
		const bool read = fzn_rpc_file_shared_with(&rpc->c, who.constData(), &roots, &room, &n) == FZN_RPC_OK;

		if (read) {
			auto shown = std::make_unique<fzn_rpc_library_show_resp_t>();

			for (size_t i = 0; i < n && i < 5u; i++)
				files << (fzn_rpc_library_show(&rpc->c, roots[i], shown.get()) == FZN_RPC_OK && shown->name_len
				                  ? QString::fromUtf8(shown->name, (int)shown->name_len)
				                  : QString::fromLatin1(QByteArray((const char *)roots[i], 4).toHex()));
		}
		free(roots);
		return [this, who, name, read, n, files]() {
			if (who != m_shared_who) {
				ask_shared();
				return;
			}
			if (!read) {
				m_shared->clear();
				return;
			}
			QStringList said = files;

			if (n > 5u)
				said << tr("%n more", nullptr, (int)(n - 5u));
			m_shared->setText(n ? tr("%1 may fetch %2 from this host: %3.")
			                              .arg(fzn_own_way(name), fzn_count_words(n, "file", "files"), fzn_own_ways(said).join(QStringLiteral(", ")))
			                    : tr("%1 may fetch none of this host's files.").arg(fzn_own_way(name)));
		};
	});
}

bool fzn_contacts_view::reading_shared() const { return m_aside->busy(); }

void fzn_contacts_view::ask_from_threads(bool safe)
{
	m_aside->ask_from_threads(safe);
	m_blocked->ask_from_threads(safe);
}

/* A PHONE'S WIDTH, sec 1558 -- below sec 1271's line, or as the host pins
 * it: the key column folds away, choosing a row saying the whole key
 * (secs 1546, 1556). */
/* EVERY FACE DRAWN, the rows left where they are, and this user's own with what can be done to it. */
void fzn_contacts_view::draw_faces()
{
	const int px = fzn_face_row_px(fontMetrics(), qtkit_touch()), own = 4 * fontMetrics().height();
	const bool has = m_faces->has(fzn_faces::own());

	m_contacts->setIconSize(QSize(px, px));
	for (int i = 0; i < m_contacts->rowCount() && i < m_keys->contact.size(); i++)
		if (QTableWidgetItem *item = m_contacts->item(i, 0))
			item->setIcon(m_faces->icon(item->text(), m_keys->contact.at(i), px, devicePixelRatioF()));
	m_picture->setPixmap(m_faces->face(QString(), fzn_faces::own(), own, devicePixelRatioF()));
	m_picture->setAccessibleName(has ? tr("Your picture") : tr("No picture of you is chosen"));
	m_picture_said->setText(has ? tr("Your contacts see this picture of you, and nobody else does.")
	                            : tr("Your contacts see the first letter of your name. They will see the picture you choose "
	                                 "in its place, and nobody else will."));
	m_picture_choose->setText(has ? tr("Choose another...") : tr("Choose a picture..."));
	m_picture_clear->setVisible(has);
	m_picture_box->setVisible(m_faces->known());
	/* THE NAME AS THE NODE HAS IT, unless another is being typed over it. */
	if (m_called_was != m_faces->my_name()) {
		const bool typed = m_called->text().trimmed() != m_called_was;

		m_called_was = m_faces->my_name();
		/* and where a card was opened before the node had said it */
		if (!m_card_row->isHidden() && m_card_self->text().isEmpty() && !m_card_self->isModified())
			m_card_self->setText(m_called_was);
		if (!typed || m_called->text().trimmed() == m_called_was)
			m_called->setText(m_called_was);
		m_called_save->setEnabled(m_called->text().trimmed() != m_called_was);
	}
	m_called_row->setVisible(m_faces->names_known());
}

bool fzn_contacts_view::set_my_name(const QString &name)
{
	const QString said = name.trimmed();
	const QByteArray bytes = said.toUtf8();
	const auto pointed = m_faces->point();

	if (bytes.size() > FZN_RPC_PEER_NAME_MAX) {
		say(tr("That name is too long."));
		return false;
	}
	if (m_giving->busy()) {
		say(tr("What was changed before it is still on its way."));
		return false;
	}
	return m_giving->start([this, bytes, said, pointed](fzn_gui_rpc *rpc) -> std::function<void()> {
		QString why;

		pointed(rpc);
		if (fzn_rpc_name_set(&rpc->c, bytes.constData(), (size_t)bytes.size()) != FZN_RPC_OK)
			why = tr("Your name was not kept: %1").arg(failed_words(rpc));
		return [this, why, said]() {
			say(!why.isEmpty()   ? why
			    : said.isEmpty() ? tr("Your name is taken away: people in your groups see a few digits of your key.")
			                     : tr("People in your groups see you as %1 from now.").arg(said));
			m_faces->picture_event();
		};
	});
}

QString fzn_contacts_view::my_name() const { return m_faces->my_name(); }

void fzn_contacts_view::picture_event(const QString &) { m_faces->picture_event(); }

void fzn_contacts_view::answer_binary(fzn_rpc_binary_answer_t answer, void *ctx)
{
	m_faces->answer_binary(answer, ctx);
	m_join->answer_binary(answer, ctx);
}

bool fzn_contacts_view::picture_offered() const { return m_faces->known(); }

QByteArray fzn_contacts_view::my_picture() const { return m_faces->bytes(fzn_faces::own()); }

bool fzn_contacts_view::set_picture(const QString &path)
{
	QFile in(path);

	if (m_giving->busy()) {
		say(tr("The picture before it is still on its way."));
		return false;
	}
	if (!fzn_open_picked(in, QIODevice::ReadOnly)) {
		say(tr("The picture could not be opened: %1").arg(in.errorString()));
		return false;
	}
	if (in.size() > (qint64)FZN_PICTURE_BYTES_MAX) {
		say(tr("That picture's file is too large to read."));
		return false;
	}
	const QByteArray file = in.readAll();
	const auto pointed = m_faces->point();
	const bool begun = m_giving->start([this, file, pointed](fzn_gui_rpc *rpc) -> std::function<void()> {
		const QByteArray made = fzn_face_made(file);
		QString why;

		pointed(rpc);
		if (made.isEmpty())
			why = tr("That file is no picture that can be read here.");
		else if (fzn_rpc_picture_set(&rpc->c, (const uint8_t *)made.constData(), (size_t)made.size()) != FZN_RPC_OK)
			why = tr("Your picture was not kept: %1").arg(failed_words(rpc));
		return [this, why]() {
			say(why.isEmpty() ? tr("Your picture is chosen: your devices and your contacts get it.") : why);
			m_faces->picture_event();
		};
	});
	if (begun)
		m_status->setText(tr("Making your picture ready..."));
	return begun;
}

bool fzn_contacts_view::clear_picture()
{
	const auto pointed = m_faces->point();

	if (m_giving->busy()) {
		say(tr("The picture before it is still on its way."));
		return false;
	}
	return m_giving->start([this, pointed](fzn_gui_rpc *rpc) -> std::function<void()> {
		QString why;

		pointed(rpc);
		if (fzn_rpc_picture_clear(&rpc->c) != FZN_RPC_OK)
			why = tr("Your picture was not taken away: %1").arg(failed_words(rpc));
		return [this, why]() {
			say(why.isEmpty() ? tr("Your picture is taken away: your contacts see your initial again.") : why);
			m_faces->picture_event();
		};
	});
}

void fzn_contacts_view::resizeEvent(QResizeEvent *event)
{
	QWidget::resizeEvent(event);
	const bool narrow = fzn_phone_layout(event->size().width());
	m_contacts->setColumnHidden(1, narrow);
	m_requests->setColumnHidden(1, narrow);
}
