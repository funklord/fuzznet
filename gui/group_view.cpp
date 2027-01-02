/* One group's members, as a widget: gui/group_view.h, sec 1143. */
#include "group_view.h"
#include "let_press.h"
#include "tab_as_read.h"
#include "words_button.h"
#include "group_code_view.h"
#include "type_here.h"

#include <qtkit/qtkit_field.h>
#include <qtkit/qtkit_activity.h>
#include <qtkit/qtkit_flow_layout.h>
#include "contrast.h"
#include "face.h"
#include "ask_aside.h"
#include "blocked_people.h"
#include "staged_file.h"
#include "compact.h"
#include "count_words.h"
#include "answer_near.h"
#include "plain_label.h"
#include <qtkit/qtkit_sheet.h>
#include "combo.h"
#include <qtkit/qtkit_refill.h>
#include "keep_place.h"
#include <qtkit/qtkit_list.h>
#include <qtkit/qtkit_wrapping_check.h>

#include "rpc_ask.h"
#include "own_way.h"

#include <QByteArray>
#include <QCheckBox>
#include <QComboBox>
#include <QFile>
#include <QFileDialog>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QPointer>
#include <QListWidget>
#include <QPushButton>
#include <QSet>
#include <QVBoxLayout>

#include <stdlib.h>
#include <string.h>

/* WHAT THE NODE NAMES A MEMBER BY: their contact name, or for one who is no
 * contact their key, 64 hex, which the node takes too (sec 1985) -- by name
 * alone the group's maker could not take out somebody another admin added.
 * Empty for this user. */
#define ROLE_NAME (Qt::UserRole)
#define ROLE_ADMIN (Qt::UserRole + 1)
/* WHAT THE PERSON READS THEM AS: the name, or the key's first 16 digits, as
 * their lines are signed. */
#define ROLE_SAID (Qt::UserRole + 2)
/* ONE WHO IS NO CONTACT, whom this user may ask to be one. */
#define ROLE_STRANGER (Qt::UserRole + 3)

static QString failed_words(const fzn_gui_rpc *r)
{
	return QString::fromUtf8(fzn_gui_rpc_silent(r));
}

fzn_group_view::fzn_group_view(fzn_notebook_view_ask_t ask, void *ask_ctx, QWidget *parent)
    : QWidget(parent), m_rpc(new fzn_gui_rpc), m_faces(new fzn_faces(this, ask, ask_ctx, [this]() { draw_faces(); })),
      m_giving(new fzn_ask_aside(this, ask, ask_ctx)), m_admin(false)
{
	fzn_gui_rpc_init(m_rpc, ask, ask_ctx);

	m_title = fzn_plain_label(this);
	m_picture = fzn_plain_label(this);
	m_picture->setObjectName(QStringLiteral("group_picture"));
	m_picture->hide();
	m_members = new QListWidget(this);
	m_members->setAccessibleName(tr("Members"));
	m_contacts = new fzn_combo_box(this);
	m_contacts->setAccessibleName(tr("Contact to add"));
	m_contacts->setPlaceholderText(tr("Choose a contact"));
	m_add = new QPushButton(tr("Add"), this);
	m_remove = new QPushButton(tr("Remove"), this);
	m_make_admin = new QPushButton(tr("Make admin"), this);
	m_unmake_admin = new QPushButton(tr("No longer admin"), this);
	m_earlier = new qtkit_wrapping_check(tr("Members added later get the earlier lines"), this);
	m_leave = new QPushButton(tr("Leave group"), this);
	/* THE NAME, sec 2142, ASKED INLINE as a new group's is (sec 1496). */
	m_name_ask = new QPushButton(tr("Rename group..."), this);
	m_name_ask->setToolTip(tr("Give the group another name, for everyone in it"));
	/* ITS PICTURE, sec 2265: offered to an admin, where the node knows of pictures. */
	m_picture_choose = new QPushButton(tr("Choose a picture..."), this);
	m_picture_choose->setToolTip(tr("Give the group a picture, for everyone in it"));
	m_picture_clear = new QPushButton(tr("Take the picture away"), this);
	connect(m_picture_choose, &QPushButton::clicked, [this]() {
		/* THE GROUP IT WAS ASKED OF, whatever is shown, or gone, once one is chosen. */
		const QPointer<fzn_group_view> here(this);
		const QByteArray of = m_id;
		const QString path = QFileDialog::getOpenFileName(this, tr("A picture for %1").arg(fzn_own_way(m_group)), QString(),
		                                                  qtkit_name_filter(tr("Pictures (*.png *.jpg *.jpeg *.webp *.gif *.heic *.bmp)")));
		if (!path.isEmpty() && here && m_id == of)
			(void)set_picture(path);
	});
	connect(m_picture_clear, &QPushButton::clicked, [this]() { (void)clear_picture(); });
	/* PEOPLE LET IN BY A CODE, sec 2270. */
	m_code_ask = new fzn_words_button(tr("Let people join by a code..."), this);
	m_code = new fzn_group_code_view(ask, ask_ctx, this);
	m_code->hide();
	m_code_ask->hide();
	connect(m_code_ask, &QPushButton::clicked, [this]() { show_code(m_code->isHidden()); });
	/* A CONTACT, sec 2266: of anybody in the group, admin or not. */
	m_contact_ask = new QPushButton(tr("Ask to be a contact..."), this);
	m_contact_ask->setToolTip(tr("Ask this member to be your contact; they answer from their requests"));
	m_block = new QPushButton(tr("Block"), this);
	m_block->setObjectName(QStringLiteral("group_block"));
	m_block->hide();
	m_blocked = new fzn_blocked_list(ask, ask_ctx, this, false);
	m_blocked->point([this]() { return m_faces->point(); });
	m_blocked->on_said([this](const QString &line) { m_status->setText(line); });
	m_blocked->on_read([this]() {
		mark_blocked();
		judge_block();
	});
	m_blocked->on_changed([this]() {
		if (m_members_changed)
			m_members_changed(m_group);
	});
	connect(m_block, &QPushButton::clicked, [this]() {
		QListWidgetItem *item = m_members->currentItem();
		if (!contact_ask_offered(m_members->currentRow()))
			return;
		const QByteArray key = item->data(ROLE_NAME).toByteArray();
		const bool on = !m_blocked->people().holds(QByteArray::fromHex(key));
		if (!on || m_again.confirmed(QStringLiteral("block ") + QString::fromLatin1(key)))
			(void)block(m_members->currentRow(), on);
		else
			m_status->setText(tr("Press Block again to block %1: nothing they ask will reach you, their lines here are not shown, "
			                     "and they are not told.").arg(item->data(ROLE_SAID).toString()));
	});
	m_contact_row = new QWidget(this);
	m_contact_name = new QLineEdit(m_contact_row);
	m_contact_name->setPlaceholderText(tr("What you call them"));
	m_contact_name->setAccessibleName(tr("What you call them"));
	m_contact_self = new QLineEdit(m_contact_row);
	m_contact_self->setPlaceholderText(tr("Your name, as they read it"));
	m_contact_self->setAccessibleName(tr("Your name, as they read it"));
	auto *contact_send = new QPushButton(tr("Ask"), m_contact_row);
	auto *contact_leave = new QPushButton(tr("Cancel"), m_contact_row);
	/* THE NAME'S ROW HAS ONE TOO. */
	contact_send->setAccessibleName(tr("Ask to be a contact"));
	contact_leave->setAccessibleName(tr("Cancel asking"));
	{
		auto *asking = new QVBoxLayout(m_contact_row);
		auto *buttons = new qtkit_flow_layout(nullptr, -1, -1, -1);

		fzn_no_margins(asking);
		/* EACH SAYS WHOSE NAME IT IS: filled in, its placeholder says nothing (sec 2337). */
		asking->addWidget(fzn_plain_label(tr("What you call them"), m_contact_row));
		asking->addWidget(m_contact_name);
		asking->addWidget(fzn_plain_sentence(tr("Your name, as they will read it"), m_contact_row));
		asking->addWidget(m_contact_self);
		buttons->addWidget(contact_send);
		buttons->addWidget(contact_leave);
		asking->addLayout(buttons);
	}
	m_contact_row->hide();
	qtkit_enter_key(m_contact_name, Qt::EnterKeyNext);
	qtkit_enter_key(m_contact_self, Qt::EnterKeySend);
	connect(m_contact_ask, &QPushButton::clicked, [this]() { ask_contact(); });
	connect(contact_send, &QPushButton::clicked,
	        [this]() { send_contact_ask(m_members->currentRow(), m_contact_name->text(), m_contact_self->text()); });
	connect(m_contact_name, &QLineEdit::returnPressed, [this]() { fzn_type_here(m_contact_self); });
	connect(m_contact_self, &QLineEdit::returnPressed, contact_send, &QPushButton::click);
	connect(contact_leave, &QPushButton::clicked, [this]() { show_contact_ask(false); });
	m_name_row = new QWidget(this);
	m_name = new QLineEdit(m_name_row);
	m_name->setPlaceholderText(tr("The group's new name"));
	m_name->setAccessibleName(tr("The group's new name"));
	auto *name_give = new QPushButton(tr("Rename"), m_name_row);
	auto *name_leave = new QPushButton(tr("Cancel"), m_name_row);
	{
		/* THE BUTTONS UNDER THE NAME, sec 2370: beside it they left four letters of it in
		 * sight with large letters on a phone, and the page was wider than the screen. */
		auto *naming = new QVBoxLayout(m_name_row);
		auto *buttons = new qtkit_flow_layout(nullptr, 0, -1, -1);
		fzn_no_margins(naming);
		naming->addWidget(m_name);
		buttons->addWidget(name_give);
		buttons->addWidget(name_leave);
		naming->addLayout(buttons);
	}
	m_name_row->hide();
	qtkit_enter_key(m_name, Qt::EnterKeyDone);
	connect(m_name_ask, &QPushButton::clicked, [this]() { ask_name(); });
	connect(name_give, &QPushButton::clicked, [this]() { rename(m_name->text()); });
	connect(m_name, &QLineEdit::returnPressed, name_give, &QPushButton::click);
	connect(name_leave, &QPushButton::clicked, [this]() { show_naming(false); });
	m_taken_note = fzn_plain_label(this);
	m_taken_note->setWordWrap(true);
	m_take_out = new QPushButton(tr("Take it out"), this);
	m_unsealable_note = fzn_plain_label(this);
	m_unsealable_note->setWordWrap(true);
	m_unsealable_note->hide();
	m_status = fzn_plain_label(this);
	m_status->setWordWrap(true);

	auto *add_row = new QHBoxLayout;
	add_row->addWidget(m_contacts, 1);
	add_row->addWidget(m_add);
	/* A ROW THAT WRAPS: three buttons side by side cut "No longer admin"
	 * short in a pane at 900x600 (fuzzypickles' walk), and longer words in
	 * another language cut more. */
	auto *member_row = new qtkit_flow_layout(nullptr, -1, -1, -1);
	member_row->addWidget(m_remove);
	member_row->addWidget(m_make_admin);
	member_row->addWidget(m_unmake_admin);
	member_row->addWidget(m_contact_ask);
	member_row->addWidget(m_block);
	auto *col = new QVBoxLayout(this);
	auto *head = new QHBoxLayout;
	head->addWidget(m_picture);
	head->addWidget(m_title, 1);
	col->addLayout(head);
	col->addWidget(m_members, 1);
	col->addLayout(member_row);
	col->addWidget(m_contact_row);
	col->addWidget(m_taken_note);
	col->addWidget(m_take_out, 0, Qt::AlignLeft);
	col->addWidget(m_unsealable_note);
	col->addLayout(add_row);
	col->addWidget(m_earlier);
	auto *group_row = new qtkit_flow_layout(nullptr, -1, -1, -1);
	group_row->addWidget(m_name_ask);
	group_row->addWidget(m_code_ask);
	group_row->addWidget(m_picture_choose);
	group_row->addWidget(m_picture_clear);
	group_row->addWidget(m_leave);
	col->addWidget(m_name_row);
	col->addLayout(group_row);
	col->addWidget(m_code);
	col->addWidget(m_status);

	connect(m_add, &QPushButton::clicked, [this]() { add_member(m_contacts->currentText()); });
	connect(m_contacts, QOverload<int>::of(&QComboBox::currentIndexChanged), [this](int) { enable(); });
	/* TAKING SOMEBODY OUT, OR CHANGING WHO RUNS IT, ASKED BY PRESSING AGAIN
	 * (sec 1720), as the conversations list asks the same acts (sec 1501):
	 * the first press says what the second does, to whom. */
	connect(m_remove, &QPushButton::clicked, [this]() {
		const QString chosen = member_said(m_members->currentRow());
		if (!m_admin || chosen.isEmpty())
			return;
		if (m_again.confirmed(QStringLiteral("remove ") + member_name(m_members->currentRow())))
			remove_member(m_members->currentRow());
		else
			m_status->setText(tr("Press Remove again to take %1 out of %2; an admin can add them back.")
			                          .arg(fzn_own_way(chosen), fzn_own_way(m_group)));
	});
	connect(m_make_admin, &QPushButton::clicked, [this]() {
		const QString chosen = member_said(m_members->currentRow());
		if (!m_admin || chosen.isEmpty())
			return;
		if (m_again.confirmed(QStringLiteral("admin ") + member_name(m_members->currentRow())))
			set_admin(m_members->currentRow(), true);
		else
			m_status->setText(tr("Press Make admin again to make %1 an admin of %2.").arg(fzn_own_way(chosen), fzn_own_way(m_group)));
	});
	connect(m_unmake_admin, &QPushButton::clicked, [this]() {
		const QString chosen = member_said(m_members->currentRow());
		if (!m_admin || chosen.isEmpty())
			return;
		if (m_again.confirmed(QStringLiteral("unadmin ") + member_name(m_members->currentRow())))
			set_admin(m_members->currentRow(), false);
		else
			m_status->setText(tr("Press No longer admin again to stop %1 being an admin of %2.")
			                          .arg(fzn_own_way(chosen), fzn_own_way(m_group)));
	});
	/* A DEVICE ITS PERSON TOOK OUT, sec 2052: one-way for the group -- it is let
	 * back by its key alone -- so asked again, saying whose it is. */
	connect(m_take_out, &QPushButton::clicked, [this]() {
		if (!m_admin || m_taken_keys.isEmpty())
			return;
		if (m_again.confirmed(QStringLiteral("device ") + m_taken_keys.first()))
			take_out_device();
		else
			m_status->setText(tr("Press again to take %1 out of %2: it reads nothing said there from then on.")
			                          .arg(fzn_own_way(m_taken_said.first()), fzn_own_way(m_group)));
	});
	connect(m_earlier, &QCheckBox::clicked, [this](bool on) { set_earlier(on); });
	/* LEAVING ASKED BY PRESSING AGAIN (sec 1515): one-way, and on one
	 * click before. */
	connect(m_leave, &QPushButton::clicked, [this]() {
		if (m_again.confirmed(m_group))
			leave();
		else
			m_status->setText(tr("Press Leave group again to leave %1 on all your devices; the others are told.").arg(fzn_own_way(m_group)));
	});
	connect(m_members, &QListWidget::currentRowChanged, [this](int) { enable(); });
	/* A SCREEN READER CHOOSES TOO, sec 1423: its double tap only selects. */
	qtkit_choose_by_screen_reader(m_members, nullptr);
	m_status->setText(tr("No group chosen."));
	fzn_keep_answer::said(m_status); /* the view's own words, not an answer (sec 1225) */
	enable();
	/* AN ACT's ANSWER UNDER THE ACT, sec 1731. */
	fzn_answer_near(this, m_status);
	fzn_tab_as_read(this);
}

fzn_group_view::~fzn_group_view()
{
	delete m_giving;
	delete m_faces;
	delete m_rpc;
}

/* EVERY FACE DRAWN, the rows left where they are. */
void fzn_group_view::draw_faces()
{
	/* WHAT SOMEBODY CALLS THEMSELVES is in a row's words, so the rows are made again. */
	if (m_names_drawn != m_faces->names_drawn() && !m_group.isEmpty()) {
		m_names_drawn = m_faces->names_drawn();
		(void)refresh();
		return;
	}
	m_faces->on_rows(m_members);
	const bool has = m_faces->has(m_id);

	m_picture->setPixmap(has ? m_faces->face(QString(), m_id, 3 * fontMetrics().height(), devicePixelRatioF()) : QPixmap());
	m_picture->setAccessibleName(has ? tr("The picture of %1").arg(fzn_own_way(m_group)) : QString());
	m_picture->setVisible(has);
	m_picture_choose->setText(has ? tr("Choose another picture...") : tr("Choose a picture..."));
	m_picture_choose->setVisible(picture_offered());
	m_picture_clear->setVisible(has && picture_offered());
}

bool fzn_group_view::code_offered() const { return m_admin && m_id.size() == 32; }

void fzn_group_view::show_code(bool on)
{
	const bool shown = on && code_offered();

	if (shown) {
		m_code->set_group(m_id, m_group);
		(void)m_code->read();
	}
	m_code->setVisible(shown);
	m_code_ask->setText(shown ? tr("Put the code away") : tr("Let people join by a code..."));
}

bool fzn_group_view::picture_offered() const { return m_admin && m_id.size() == 32 && m_faces->known(); }

QByteArray fzn_group_view::picture() const { return m_faces->bytes(m_id); }

bool fzn_group_view::set_picture(const QString &path)
{
	QFile in(path);

	if (!picture_offered())
		return false;
	if (m_giving->busy()) {
		m_status->setText(tr("The picture before it is still on its way."));
		return false;
	}
	if (!fzn_open_picked(in, QIODevice::ReadOnly)) {
		m_status->setText(tr("The picture could not be opened: %1").arg(in.errorString()));
		return false;
	}
	if (in.size() > (qint64)FZN_PICTURE_BYTES_MAX) {
		m_status->setText(tr("That picture's file is too large to read."));
		return false;
	}
	const QByteArray file = in.readAll(), id = m_id;
	const QString group = m_group;
	const auto pointed = m_faces->point();
	const bool begun = m_giving->start([this, file, id, group, pointed](fzn_gui_rpc *rpc) -> std::function<void()> {
		const QByteArray made = fzn_face_made(file);
		QString why;

		pointed(rpc);
		if (made.isEmpty())
			why = tr("That file is no picture that can be read here.");
		else if (fzn_rpc_group_picture_set(&rpc->c, (const uint8_t *)id.constData(), (const uint8_t *)made.constData(),
		                                   (size_t)made.size())
		         != FZN_RPC_OK)
			why = tr("The picture of %1 was not kept: %2").arg(fzn_own_way(group), failed_words(rpc));
		return [this, why, group]() {
			m_status->setText(why.isEmpty() ? tr("%1 has the picture now, for everyone in it.").arg(fzn_own_way(group)) : why);
			m_faces->picture_event();
		};
	});
	if (begun)
		m_status->setText(tr("Making the picture ready..."));
	return begun;
}

bool fzn_group_view::clear_picture()
{
	const QByteArray id = m_id;
	const QString group = m_group;
	const auto pointed = m_faces->point();

	if (!picture_offered())
		return false;
	if (m_giving->busy()) {
		m_status->setText(tr("The picture before it is still on its way."));
		return false;
	}
	return m_giving->start([this, id, group, pointed](fzn_gui_rpc *rpc) -> std::function<void()> {
		QString why;

		pointed(rpc);
		if (fzn_rpc_group_picture_clear(&rpc->c, (const uint8_t *)id.constData()) != FZN_RPC_OK)
			why = tr("The picture of %1 was not taken away: %2").arg(fzn_own_way(group), failed_words(rpc));
		return [this, why, group]() {
			m_status->setText(why.isEmpty() ? tr("%1 has no picture now.").arg(fzn_own_way(group)) : why);
			m_faces->picture_event();
		};
	});
}

void fzn_group_view::picture_event(const QString &) { m_faces->picture_event(); }

void fzn_group_view::answer_binary(fzn_rpc_binary_answer_t answer, void *ctx)
{
	m_faces->answer_binary(answer, ctx);
	m_code->answer_binary(answer, ctx);
}

void fzn_group_view::set_group(const QString &name)
{
	/* EMPTIED ON A CHANGE, sec 1552: a refresh of the new group that fails
	 * left the old group's members under the new one's title
	 * (fuzzypickles' test_the_roster_follows_the_selection). */
	if (name != m_group) {
		/* AN ARMED PRESS IS THE OLD GROUP's, sec 2025, and goes with it:
		 * armed for carol in A, one press in B took her out of B, and
		 * Leave armed in A left A at one press after a look at B. */
		m_again = fzn_press_again();
		m_members->clear();
		fzn_forget_choice(m_contacts);
		m_members->setAccessibleName(tr("Members"));
		m_admin = false;
		m_earlier_known = false;
		m_taken_keys.clear();
		m_taken_said.clear();
		m_unsealable_said.clear();
		m_id.clear();
		show_naming(false);
		show_contact_ask(false);
		enable();
	}
	m_group = name;
	m_title->setText(name);
}

bool fzn_group_view::refresh()
{
	fzn_rpc_group_show_resp_t show;
	fzn_rpc_peer_list_resp_t peers;
	QByteArray group = m_group.toUtf8();
	int earlier = 0;
	size_t i;
	fzn_keep_answer answer(m_status);

	memset(&show, 0, sizeof show);
	memset(&peers, 0, sizeof peers);
	if (group.isEmpty())
		return false;
	int shown = fzn_rpc_group_show(&m_rpc->c, group.constData(), (size_t)group.size(), &show);
	/* GONE UNDER THAT NAME, sec 2142: an admin, or another device of this
	 * user's, may have given it another. */
	if (shown != FZN_RPC_OK && m_rpc->c.answered && follow_name()) {
		group = m_group.toUtf8();
		free(show.members);
		memset(&show, 0, sizeof show);
		shown = fzn_rpc_group_show(&m_rpc->c, group.constData(), (size_t)group.size(), &show);
	}
	if (shown != FZN_RPC_OK || fzn_rpc_peer_list(&m_rpc->c, &peers) != FZN_RPC_OK) {
		m_status->setText(failed_words(m_rpc));
		fzn_keep_answer::said(m_status);
		free(show.members);
		free(peers.entries);
		m_admin = false;
		enable();
		return false;
	}
	m_id = QByteArray((const char *)show.chat_id, 32);
	/* THE PERSON'S PLACE AND THEIR LAST ANSWER, kept across the refill
	 * (sec 1225). */
	/* WHAT EACH HOLDS OF THIS HOST'S LINES, sec 1510: asked apart, as the
	 * call says a roster wants it; a node that cannot say leaves the rows
	 * unmarked. */
	const bool watered = fzn_rpc_group_water(&m_rpc->c, group.constData(), (size_t)group.size(), &show) == FZN_RPC_OK;
	/* THE LINES TYPED INTO STAND while the rows are written anew, and are judged once the
	 * place is back: let go last, so after it. */
	struct filling {
		fzn_group_view *v;
		explicit filling(fzn_group_view *view) : v(view) { v->m_filling = true; }
		~filling()
		{
			v->m_filling = false;
			v->judge_contact_ask();
		}
	} hold(this);
	qtkit_keep_place member_place(m_members, 0, ROLE_NAME);
	m_members->clear();
	QSet<QString> in;
	/* WHO WAS ASKED TO BE A CONTACT and has not answered: named here by this user already, and
	 * a contact only once they say yes. Asked apart; a node that cannot say leaves them unmarked. */
	QSet<QByteArray> waiting;
	{
		static fzn_rpc_contact_asked_list_resp_t sent;

		if (fzn_rpc_contact_asked_list(&m_rpc->c, &sent) == FZN_RPC_OK)
			for (i = 0; i < sent.count; i++)
				waiting.insert(QByteArray((const char *)sent.entries[i].root_pubkey, 32));
	}
	for (i = 0; i < show.member_count; i++) {
		const fzn_rpc_group_member_entry_t *m = &show.members[i];
		QString name = QString::fromUtf8(m->name, (int)m->name_len);
		const bool you = !memcmp(m->root_pubkey, show.self_root, 32);
		const QString key = QString::fromLatin1(QByteArray((const char *)m->root_pubkey, 32).toHex());
		/* ONE WHO IS NO CONTACT, BY THE KEY'S FIRST DIGITS (sec 1985): two such
		 * read "(not a contact)" both, and their lines are signed by those digits --
		 * or by what they call themselves, where they said (sec 2267). */
		const QString called = you || !name.isEmpty() ? QString() : m_faces->called(QByteArray((const char *)m->root_pubkey, 32));
		QString said = you ? tr("you")
		               : !name.isEmpty() ? fzn_own_way(name)
		               : !called.isEmpty()
		                       ? tr("%1 %2").arg(fzn_own_way(called), fzn_own_way(QString::fromUtf8(fzn_rpc_group_nameless_label(&show, i))))
		                       : tr("%1 %2").arg(fzn_own_way(QString::fromUtf8(fzn_rpc_group_nameless_label(&show, i))), key.left(16));
		if (m->admin)
			said += tr(" (admin)");
		if (!you && !name.isEmpty() && waiting.contains(QByteArray((const char *)m->root_pubkey, 32)))
			said += tr(" -- asked to be a contact");
		/* THE HOST'S BADGE, sec 1549 -- where a member is, from its own
		 * source (fuzzypickles' Nearby), as the conversations list's
		 * (sec 1232); dimmed when stale. */
		bool stale = false;
		const QString badge = m_badge && !you && !name.isEmpty() ? m_badge(name, &stale) : QString();
		if (!badge.isEmpty())
			said += QStringLiteral(" -- ") + badge;
		if (watered && !you && show.own_high_seq)
			/* PLACES, both, in this host's stream (node/groups.c's `have`): whether
			 * one is behind, and no count of messages (sec 1772), as a reaction,
			 * a line sealed again for a newcomer and one trimmed have one too. */
			said += !m->heard                            ? tr(" -- has said nothing yet")
			        : m->acked_seq >= show.own_high_seq ? tr(" -- has all your lines")
			                                            : tr(" -- has not all your lines yet");
		auto *item = new QListWidgetItem(said, m_members);
		item->setData(ROLE_NAME, you ? QString() : !name.isEmpty() ? name : key);
		item->setData(ROLE_SAID, you ? QString() : !name.isEmpty() ? name : !called.isEmpty() ? called : tr("the member %1").arg(key.left(16)));
		item->setData(ROLE_ADMIN, (bool)m->admin);
		item->setData(ROLE_STRANGER, !you && name.isEmpty());
		/* THIS PERSON'S OWN PICTURE beside "you", kept by the key of no one. */
		if (!called.isEmpty())
			item->setToolTip(fzn_plain_tip(tr("What they call themselves. Their key: %1").arg(key)));
		fzn_faces::of_row(item, name.isEmpty() ? called.mid(1) : name, you ? fzn_faces::own() : QByteArray((const char *)m->root_pubkey, 32));
		if (!badge.isEmpty() && stale)
			item->setForeground(fzn_dim(palette()));
		if (!name.isEmpty())
			in.insert(name);
	}
	m_names_drawn = m_faces->names_drawn();
	m_faces->look();
	mark_blocked(); /* by the last look, until this one is read */
	m_blocked->refresh();
	draw_faces();
	/* THE CONTACTS TO ADD, PUT BACK ONLY WHEN THEY DIFFER and never while
	 * their list is open (sec 1989, as sec 1735's choosers): a host's poll
	 * that cleared and filled them closed the list a person had open, or
	 * moved the name they pointed at. The one chosen is kept by name; gone, or
	 * just added, none is (sec 2199), where Add was then aimed at the next. */
	{
		QList<qtkit_combo_item> items;

		for (i = 0; i < peers.count; i++) {
			QString name = QString::fromUtf8(peers.entries[i].name, (int)peers.entries[i].name_len);
			/* ONLY AN ACTIVE CONTACT JOINS: a suspended or retired one is
			 * listed with its state (sec 1118), and the node would refuse it. */
			if (peers.entries[i].state == FZN_RPC_CONTACT_ACTIVE && !in.contains(name))
				items.append({ name, QVariant() });
		}
		const QSignalBlocker quiet(m_contacts); /* enable() below, once the rest is read */

		fzn_fill_choice(m_contacts, items);
	}
	/* HOW MANY, sec 1548: in the heading and to a screen reader, as
	 * fuzzypickles' roster says "Members (n)". */
	m_title->setText(tr("%1 -- %2").arg(fzn_own_way(m_group), fzn_count_words(m_members->count(), "member", "members")));
	m_members->setAccessibleName(tr("Members (%1)").arg(m_members->count()));
	m_admin = show.is_admin;
	/* THE EARLIER-LINES SETTING ASKED APART (sec 1540): one that cannot be
	 * read leaves the roster shown and the setting unoffered, said --
	 * where it failed the whole refresh (fuzzypickles' 0950Z). */
	m_earlier_known = fzn_rpc_group_earlier_get(&m_rpc->c, group.constData(), (size_t)group.size(), &earlier)
	                  == FZN_RPC_OK;
	if (m_earlier_known)
		m_earlier->setChecked(earlier);
	const QString unread = m_earlier_known
	                               ? QString()
	                               : tr("Whether members added later get the earlier lines could not be read: %1")
	                                         .arg(failed_words(m_rpc));
	/* THE DEVICES TAKEN OUT BY THEIR OWN PERSON, LISTED STILL, sec 2052: asked apart, as
	 * the water is; a node that cannot say offers nothing. */
	m_taken_keys.clear();
	m_taken_said.clear();
	m_unsealable_said.clear();
	{
		fzn_rpc_group_host_t *hosts = nullptr;
		size_t n = 0;

		if (fzn_rpc_group_hosts(&m_rpc->c, group.constData(), (size_t)group.size(), &hosts, &n) == FZN_RPC_OK) {
			for (i = 0; i < n; i++) {
				if (hosts[i].state == FZN_RPC_GROUP_HOST_TAKEN_OUT) {
					const QString key = QString::fromLatin1(QByteArray((const char *)hosts[i].host, 32).toHex());
					m_taken_keys << key;
					m_taken_said << tr("%1's device %2").arg(fzn_own_way(QString::fromUtf8(hosts[i].member)), key.left(16));
				} else if (hosts[i].state == FZN_RPC_GROUP_HOST_UNSEALABLE) {
					const QString key = QString::fromLatin1(QByteArray((const char *)hosts[i].host, 32).toHex());
					m_unsealable_said << tr("%1's device %2").arg(fzn_own_way(QString::fromUtf8(hosts[i].member)), key.left(16));
				}
			}
		}
		free(hosts);
	}
	m_status->setText(m_admin ? QString() : tr("Only the group's admins change who is in it."));
	free(show.members);
	free(peers.entries);
	member_place.restore();
	enable();
	answer.restore();
	/* SAID OVER A KEPT ANSWER: it is this refresh's own news. */
	if (!unread.isEmpty())
		m_status->setText(unread);
	return true;
}

QString fzn_group_view::member_name(int row) const
{
	QListWidgetItem *item = row >= 0 ? m_members->item(row) : nullptr;
	return item ? item->data(ROLE_NAME).toString() : QString();
}

QString fzn_group_view::member_said(int row) const
{
	QListWidgetItem *item = row >= 0 ? m_members->item(row) : nullptr;
	return item ? item->data(ROLE_SAID).toString() : QString();
}

void fzn_group_view::enable()
{
	QListWidgetItem *item = m_members->currentItem();
	const bool named = item && !item->data(ROLE_NAME).toString().isEmpty();
	const bool admin = item && item->data(ROLE_ADMIN).toBool();
	/* WHO MAY CHANGE THE GROUP: an admin, of any member but this user -- a
	 * contact by name, anybody else by key (sec 1985). */
	fzn_let_press(m_add, m_admin && m_contacts->currentIndex() >= 0);
	fzn_let_press(m_contacts, m_admin);
	fzn_let_press(m_remove, m_admin && named);
	fzn_let_press(m_make_admin, m_admin && named && !admin);
	fzn_let_press(m_unmake_admin, m_admin && named && admin);
	m_earlier->setEnabled(m_admin && m_earlier_known);
	m_leave->setEnabled(!m_group.isEmpty());
	m_name_ask->setEnabled(m_admin);
	judge_contact_ask();
	draw_faces();
	m_code_ask->setVisible(code_offered());
	/* PUT AWAY with the group it is of, or with being in charge of it; else under the name the
	 * group has now, and with who came in by it since. */
	if (!m_code->isHidden())
		show_code(code_offered() && m_code->group() == m_id);
	if (!m_admin && !m_name_row->isHidden())
		show_naming(false);
	/* SAID TO AN ADMIN ONLY, who can act on it: the others' admins are told. */
	m_taken_note->setVisible(m_admin && !m_taken_said.isEmpty());
	m_take_out->setVisible(m_admin && !m_taken_said.isEmpty());
	if (m_admin && !m_taken_said.isEmpty())
		m_taken_note->setText(m_taken_said.size() == 1
		                              ? tr("%1 was taken out by its person, and still reads what is said here until "
		                                   "you take it out of the group.")
		                                        .arg(fzn_own_way(m_taken_said.first()))
		                              : tr("%1 and %2 more devices were taken out by their person, and still read what "
		                                   "is said here until you take them out of the group, one at a time.")
		                                        .arg(fzn_own_way(m_taken_said.first()))
		                                        .arg(m_taken_said.size() - 1));
	/* SAID TO EVERY MEMBER: only the device's own person can do anything about it. */
	m_unsealable_note->setVisible(!m_unsealable_said.isEmpty());
	if (!m_unsealable_said.isEmpty())
		m_unsealable_note->setText(
		        m_unsealable_said.size() == 1
		                ? tr("%1 can read nothing said here: the key it gave the group cannot be used. It can again "
		                     "once it gives another.")
		                          .arg(fzn_own_way(m_unsealable_said.first()))
		                : tr("%1 and %2 more devices can read nothing said here: the keys they gave the group "
		                     "cannot be used. Each can again once it gives another.")
		                          .arg(fzn_own_way(m_unsealable_said.first()))
		                          .arg(m_unsealable_said.size() - 1));
}

bool fzn_group_view::take_out_device()
{
	QByteArray group = m_group.toUtf8(), key = QByteArray::fromHex(m_taken_keys.value(0).toLatin1());
	const QString said = m_taken_said.value(0);
	if (!m_admin || key.size() != 32)
		return false;
	if (fzn_rpc_group_host_out(&m_rpc->c, group.constData(), (size_t)group.size(), (const uint8_t *)key.constData(), 1)
	    != FZN_RPC_OK) {
		m_status->setText(failed_words(m_rpc));
		return false;
	}
	refresh();
	m_status->setText(tr("Took %1 out of %2: it reads nothing said there from now on.").arg(said, fzn_own_way(m_group)));
	if (m_members_changed)
		m_members_changed(m_group);
	return true;
}

QStringList fzn_group_view::taken_out() const { return m_taken_said; }

bool fzn_group_view::add_member(const QString &contact)
{
	QByteArray group = m_group.toUtf8(), who = contact.toUtf8();
	if (!m_admin || who.isEmpty())
		return false;
	if (fzn_rpc_group_add_member(&m_rpc->c, group.constData(), (size_t)group.size(), who.constData(),
	                             (size_t)who.size())
	    != FZN_RPC_OK) {
		m_status->setText(failed_words(m_rpc));
		return false;
	}
	refresh();
	m_status->setText(tr("Added %1.").arg(fzn_own_way(contact)));
	if (m_members_changed)
		m_members_changed(m_group);
	return true;
}

bool fzn_group_view::remove_member(int row)
{
	QString name = member_name(row), said = member_said(row);
	QByteArray group = m_group.toUtf8(), who = name.toUtf8();
	if (!m_admin || name.isEmpty())
		return false;
	if (fzn_rpc_group_remove_member(&m_rpc->c, group.constData(), (size_t)group.size(), who.constData(),
	                                (size_t)who.size())
	    != FZN_RPC_OK) {
		m_status->setText(failed_words(m_rpc));
		return false;
	}
	refresh();
	m_status->setText(tr("Removed %1.").arg(said));
	if (m_members_changed)
		m_members_changed(m_group);
	return true;
}

bool fzn_group_view::set_admin(int row, bool make)
{
	QString name = member_name(row), said = member_said(row);
	QByteArray group = m_group.toUtf8(), who = name.toUtf8();
	size_t approvals = 0, needed = 0;
	if (!m_admin || name.isEmpty() || m_members->item(row)->data(ROLE_ADMIN).toBool() == make)
		return false;
	if (fzn_rpc_group_admin(&m_rpc->c, group.constData(), (size_t)group.size(), who.constData(),
	                        (size_t)who.size(), make ? 1 : 0, &approvals, &needed)
	    != FZN_RPC_OK) {
		m_status->setText(failed_words(m_rpc));
		return false;
	}
	refresh();
	/* A PROPOSAL until a majority of the admins asks the same. */
	m_status->setText(needed ? tr("Asked: %1 of the %2 admins needed have asked so far.").arg(approvals).arg(needed)
	                  : make ? tr("%1 is an admin.").arg(said)
	                         : tr("%1 is no longer an admin.").arg(said));
	if (m_members_changed)
		m_members_changed(m_group);
	return true;
}

bool fzn_group_view::set_earlier(bool on)
{
	QByteArray group = m_group.toUtf8();
	if (!m_admin) {
		m_earlier->setChecked(!on);
		return false;
	}
	if (fzn_rpc_group_earlier(&m_rpc->c, group.constData(), (size_t)group.size(), on ? 1 : 0) != FZN_RPC_OK) {
		m_status->setText(failed_words(m_rpc));
		m_earlier->setChecked(!on);
		return false;
	}
	m_earlier->setChecked(on);
	m_status->setText(on ? tr("Members added later get the earlier lines.")
	                     : tr("Members added later get only what is said after."));
	return true;
}

void fzn_group_view::show_naming(bool on)
{
	m_name_row->setVisible(on);
	m_name_ask->setVisible(!on);
}

void fzn_group_view::ask_name()
{
	if (!m_admin)
		return;
	m_name->setText(m_group);
	m_name->selectAll();
	show_naming(true);
	fzn_type_here(m_name);
}

bool fzn_group_view::contact_ask_offered(int row) const
{
	QListWidgetItem *item = row >= 0 ? m_members->item(row) : nullptr;

	return item && item->data(ROLE_STRANGER).toBool() && m_id.size() == 32;
}

/* THE LINES ARE FOR THE MEMBER THEY WERE OPENED ON, and no other. */
void fzn_group_view::judge_contact_ask()
{
	const int row = m_members->currentRow();

	if (m_filling)
		return;
	show_contact_ask(!m_contact_row->isHidden() && contact_ask_offered(row)
	                 && m_contact_of == m_members->item(row)->data(ROLE_NAME).toByteArray());
}

/* A MEMBER BLOCKED READS SO, sec 2337, where the group's members stand: a blocked one's lines are
 * not shown in the conversation, and their row said only that they are no contact. */
void fzn_group_view::mark_blocked()
{
	const QString stranger = QStringLiteral("(not a contact)"), blocked = tr("(blocked)");

	for (int i = 0; i < m_members->count(); i++) {
		QListWidgetItem *item = m_members->item(i);

		if (!item->data(ROLE_STRANGER).toBool())
			continue;
		const bool on = m_blocked->people().holds(QByteArray::fromHex(item->data(ROLE_NAME).toByteArray()));
		QString text = item->text();

		text.replace(on ? stranger : blocked, on ? blocked : stranger);
		if (text != item->text())
			item->setText(text);
	}
}

/* BLOCK, or Unblock for one who is: of a member who is no contact, as a contact's is where
 * the contacts are. */
void fzn_group_view::judge_block()
{
	const int row = m_members->currentRow();
	const bool offered = contact_ask_offered(row);

	if (offered)
		m_block->setText(m_blocked->people().holds(QByteArray::fromHex(m_members->item(row)->data(ROLE_NAME).toByteArray()))
		                         ? tr("Unblock")
		                         : tr("Block"));
	m_block->setVisible(offered);
}

bool fzn_group_view::block(int row, bool on)
{
	return contact_ask_offered(row)
	       && m_blocked->set(QByteArray::fromHex(m_members->item(row)->data(ROLE_NAME).toByteArray()), on,
	                         m_members->item(row)->data(ROLE_SAID).toString());
}

void fzn_group_view::show_contact_ask(bool on)
{
	judge_block();
	m_contact_row->setVisible(on);
	m_contact_ask->setVisible(!on && contact_ask_offered(m_members->currentRow()));
}

void fzn_group_view::ask_contact()
{
	const int row = m_members->currentRow();

	if (!contact_ask_offered(row))
		return;
	m_contact_of = m_members->item(row)->data(ROLE_NAME).toByteArray();
	m_contact_name->clear(); /* the last one's; the name this user gives itself stays */
	if (m_contact_self->text().isEmpty())
		m_contact_self->setText(m_faces->my_name());
	show_contact_ask(true);
	fzn_type_here(m_contact_name);
}

/* IN BINARY ALONE, so beside the window as the group's picture is. */
bool fzn_group_view::send_contact_ask(int row, const QString &name, const QString &self)
{
	if (!contact_ask_offered(row))
		return false;
	const QString called = name.trimmed(), me = self.trimmed(), group = m_group;
	if (called.isEmpty()) {
		fzn_type_here(m_contact_name);
		m_status->setText(tr("Say what you call them: the group knows them by a key alone."));
		return false;
	}
	/* NO NAME GIVEN, they would read a key and not know who asks. */
	if (me.isEmpty()) {
		fzn_type_here(m_contact_self);
		m_status->setText(tr("Give your own name too: it is how they know who asks."));
		return false;
	}
	const QByteArray key = QByteArray::fromHex(m_members->item(row)->data(ROLE_NAME).toByteArray()), id = m_id;
	const QByteArray local = called.toUtf8(), mine = me.toUtf8();
	const auto pointed = m_faces->point();
	if (key.size() != 32)
		return false;
	const bool begun = m_giving->start([this, key, id, local, mine, called, group, pointed](fzn_gui_rpc *rpc) -> std::function<void()> {
		QString why;

		pointed(rpc);
		if (fzn_rpc_member_ask(&rpc->c, (const uint8_t *)id.constData(), (const uint8_t *)key.constData(), local.constData(),
		                       (size_t)local.size(), mine.constData(), (size_t)mine.size())
		    != FZN_RPC_OK)
			why = tr("%1 was not asked: %2").arg(fzn_own_way(called), failed_words(rpc));
		return [this, why, called, group]() {
			if (!why.isEmpty()) {
				m_status->setText(why);
				return;
			}
			show_contact_ask(false);
			refresh();
			m_status->setText(tr("Asked %1 to be a contact; they answer from their requests.").arg(fzn_own_way(called)));
			if (m_members_changed)
				m_members_changed(group);
		};
	});
	m_status->setText(begun ? tr("Asking %1...").arg(fzn_own_way(called)) : tr("One thing is still on its way: try again in a moment."));
	return begun;
}

/* THE GROUP BY ITS ID AMONG THIS USER'S, under another name than it had
 * here: whether there is one, taken as this view's group and told the host. */
bool fzn_group_view::follow_name()
{
	fzn_rpc_group_list_resp_t groups;
	QString now;

	memset(&groups, 0, sizeof groups);
	if (m_id.size() == 32 && fzn_rpc_group_list(&m_rpc->c, &groups) == FZN_RPC_OK)
		for (size_t i = 0; i < groups.count; i++)
			if (!memcmp(groups.entries[i].chat_id, m_id.constData(), 32))
				now = QString::fromUtf8(groups.entries[i].name, (int)groups.entries[i].name_len);
	free(groups.entries);
	if (now.isEmpty() || now == m_group)
		return false;
	const QString was = m_group;
	m_group = now;
	if (m_renamed)
		m_renamed(was, now);
	return true;
}

bool fzn_group_view::rename(const QString &name)
{
	const QString was = m_group, to = name.trimmed();
	const QByteArray group = was.toUtf8(), given = to.toUtf8();

	if (!m_admin)
		return false;
	if (to.isEmpty()) {
		m_status->setText(tr("Type the group's new name first."));
		return false;
	}
	if (to == was) {
		show_naming(false);
		return true;
	}
	if (fzn_rpc_group_rename(&m_rpc->c, group.constData(), (size_t)group.size(), given.constData(),
	                         (size_t)given.size())
	    != FZN_RPC_OK) {
		m_status->setText(tr("%1 keeps its name: %2").arg(was, failed_words(m_rpc)));
		return false;
	}
	m_group = to;
	show_naming(false);
	if (m_renamed)
		m_renamed(was, to);
	refresh();
	m_status->setText(tr("%1 is called %2 now, for everyone in it.").arg(was, fzn_own_way(to)));
	return true;
}

bool fzn_group_view::leave()
{
	QByteArray group = m_group.toUtf8();
	if (group.isEmpty())
		return false;
	if (fzn_rpc_group_delete(&m_rpc->c, group.constData(), (size_t)group.size()) != FZN_RPC_OK) {
		m_status->setText(failed_words(m_rpc));
		return false;
	}
	m_status->setText(tr("You left %1; it is forgotten here.").arg(fzn_own_way(m_group)));
	if (m_left)
		m_left(m_group);
	m_group.clear();
	m_admin = false;
	m_members->clear();
	fzn_forget_choice(m_contacts);
	enable();
	return true;
}

QStringList fzn_group_view::members() const
{
	QStringList out;
	for (int i = 0; i < m_members->count(); i++)
		out << m_members->item(i)->text();
	return out;
}

QStringList fzn_group_view::addable() const
{
	QStringList out;
	for (int i = 0; i < m_contacts->count(); i++)
		out << m_contacts->itemText(i);
	return out;
}

bool fzn_group_view::may_change() const { return m_admin; }

void fzn_group_view::set_badge(std::function<QString(const QString &name, bool *stale)> badge)
{
	m_badge = std::move(badge);
}

void fzn_group_view::on_left(std::function<void(const QString &group)> left) { m_left = std::move(left); }

void fzn_group_view::on_members_changed(std::function<void(const QString &group)> changed)
{
	m_members_changed = std::move(changed);
}

bool fzn_group_view::earlier() const { return m_earlier->isChecked(); }

QString fzn_group_view::status() const { return m_status->text(); }
