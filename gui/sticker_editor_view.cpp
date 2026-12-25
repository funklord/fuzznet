/* Authoring a sticker pack: sticker_editor_view.h, sec 1568 -- fuzzypickles'
 * sticker editor, moved here on its author's word. */
#include "sticker_editor_view.h"
#include <qtkit/qtkit_announce.h>
#include "compact.h"
#include "count_words.h"
#include <qtkit/qtkit_sheet.h>
#include "combo.h"
#include "phone_layout.h"
#include "plain_label.h"
#include "rpc_ask.h"
#include "staged_file.h"
#include "sticker_render.h"
#include "text_box_canvas.h"

#include <qtkit/qtkit_activity.h>

#include <QApplication>
#include <QCheckBox>
#include <QComboBox>
#include <QDir>
#include <QFile>
#include <QFileDialog>
#include <QFileInfo>
#include <QFormLayout>
#include <QGridLayout>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QImage>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QPlainTextEdit>
#include <QPointer>
#include <QPushButton>
#include <QRegularExpression>
#include <QRegularExpressionValidator>
#include <QResizeEvent>
#include <QScrollArea>
#include <QSpinBox>
#include <QSplitter>
#include <QStackedWidget>
#include <QStandardItemModel>
#include <QStandardPaths>
#include <QTemporaryDir>
#include <QUrl>
#include <QVBoxLayout>

#include <string.h>

extern "C" {
#include "../hex/hex.h"
#include "../local/rpc_sticker_read.h"
}

namespace {

/* The kinds and roles a person picks from, spelled as a spec spells them,
 * so a person reading the saved file recognises what they chose. */
struct named_value {
	const char *label;
	int value;
};

const named_value kinds[] = {
	{ "static", FZN_STICKER_STATIC },   { "animated", FZN_STICKER_ANIMATED }, { "popup", FZN_STICKER_POPUP },
	{ "effect", FZN_STICKER_EFFECT },   { "message", FZN_STICKER_MESSAGE },   { "name", FZN_STICKER_NAMED },
	{ "emoji", FZN_STICKER_EMOJI },
};

const named_value roles[] = {
	{ "thumb", FZN_STICKER_THUMB },
	{ "inline", FZN_STICKER_INLINE },
	{ "main", FZN_STICKER_MAIN },
	{ "popup", FZN_STICKER_POPUP_ART },
};

const char *role_label(uint8_t role)
{
	for (const named_value &r : roles)
		if (r.value == role)
			return r.label;
	return "?";
}

const char *format_label(uint8_t format)
{
	switch (format) {
	case FZN_STICKER_LOTTIE:
		return "lottie";
	case FZN_STICKER_APNG:
		return "apng";
	case FZN_STICKER_WEBP:
		return "webp";
	case FZN_STICKER_PNG:
		return "png";
	default:
		return "?";
	}
}

/* Into one of the manifest's fixed fields, refused rather than truncated: a
 * silently shortened description is the quiet difference the writer refuses. */
bool set_bounded(char *dst, size_t *dst_len, size_t cap, const QByteArray &value)
{
	if ((size_t)value.size() > cap)
		return false;
	memcpy(dst, value.constData(), (size_t)value.size());
	dst[value.size()] = '\0';
	*dst_len = (size_t)value.size();
	return true;
}

/* A NAME A SPEC CAN CARRY: one ordinary open(2) takes. isNativePath is the
 * whole check -- Qt's virtual file engine reports an Android content:// URI
 * as existing and a file, and a spec naming one would be refused much later
 * by the build, naming nothing the person could connect to their tap. */
bool is_nameable_file(const QFileInfo &info) { return info.isNativePath() && info.exists() && info.isFile(); }

} // namespace

fzn_sticker_editor_view::fzn_sticker_editor_view(fzn_notebook_view_ask_t ask, void *ask_ctx, QWidget *parent)
    : QWidget(parent), m_rpc(new fzn_gui_rpc)
{
	/* TOLD WHEN A HOST PINS THE LAYOUT, sec 1580. */
	fzn_phone_layout_watch(this);
	fzn_gui_rpc_init(m_rpc, ask, ask_ctx);
	fzn_rpc_sticker_manifest_init(&m_manifest, nullptr, 0);

	/* ---- the pack itself ---- */
	m_pack_box = new QWidget(this);
	m_pack_grid = new QGridLayout(m_pack_box);
	fzn_no_margins(m_pack_grid);
	m_pack_label = fzn_plain_label(tr("Pack name"), m_pack_box);
	m_pack_name = new QLineEdit(m_pack_box);
	m_pack_name->setObjectName(QStringLiteral("sticker_editor_pack_name"));
	m_pack_name->setAccessibleName(tr("Pack name"));
	m_pack_name->setPlaceholderText(tr("what this collection is called"));
	m_folder_button = new QPushButton(tr("Pack folder..."), m_pack_box);
	m_folder_button->setObjectName(QStringLiteral("sticker_editor_folder"));
	m_folder_label = fzn_plain_label(tr("no folder yet"), m_pack_box);
	m_folder_label->setObjectName(QStringLiteral("sticker_editor_folder_label"));
	/* WRAPPED: a label's minimum is its whole text, and a folder path would
	 * hold a phone's page wider than the screen. */
	m_folder_label->setWordWrap(true);
	m_folder_label->setTextInteractionFlags(Qt::TextSelectableByMouse);

	/* ---- the stickers in this pack ---- */
	m_list_side = new QWidget(this);
	auto *left_box = new QVBoxLayout(m_list_side);
	fzn_no_margins(left_box);
	m_stickers = new QListWidget(m_list_side);
	m_stickers->setObjectName(QStringLiteral("sticker_editor_list"));
	m_stickers->setAccessibleName(tr("Stickers in this pack"));
	left_box->addWidget(m_stickers, 1);
	auto *list_buttons = new QHBoxLayout();
	auto *add_button = new QPushButton(tr("Add sticker"), m_list_side);
	add_button->setObjectName(QStringLiteral("sticker_editor_add"));
	auto *remove_button = new QPushButton(tr("Remove"), m_list_side);
	remove_button->setObjectName(QStringLiteral("sticker_editor_remove"));
	remove_button->setAccessibleName(tr("Remove the sticker chosen"));
	list_buttons->addWidget(add_button);
	list_buttons->addWidget(remove_button);
	list_buttons->addStretch(1);
	left_box->addLayout(list_buttons);

	/* ---- everything about the sticker chosen ---- */
	m_detail = new QWidget(this);
	auto *right_box = new QVBoxLayout(m_detail);
	fzn_no_margins(right_box);

	m_form = new QFormLayout();
	/* Text, not a spin box: an id is 64 bits, and empty is the usual
	 * answer -- the node derives one from the art. */
	m_id = new QLineEdit(m_detail);
	m_id->setObjectName(QStringLiteral("sticker_editor_id"));
	m_id->setPlaceholderText(tr("from the art"));
	m_id->setAccessibleName(tr("Sticker id, empty to take it from the art"));
	m_id->setValidator(new QRegularExpressionValidator(QRegularExpression(QStringLiteral("[0-9]{0,20}")), m_id));
	/* Said to the keyboard too, which otherwise opens on letters it refuses. */
	m_id->setInputMethodHints(Qt::ImhDigitsOnly);
	m_form->addRow(tr("Id"), m_id);

	m_kind = new fzn_combo_box(m_detail);
	m_kind->setObjectName(QStringLiteral("sticker_editor_kind"));
	m_kind->setAccessibleName(tr("Kind of sticker"));
	for (const named_value &k : kinds)
		m_kind->addItem(QString::fromLatin1(k.label), k.value);
	m_form->addRow(tr("Kind"), m_kind);

	auto *flags = new QHBoxLayout();
	m_flag_sound = new QCheckBox(tr("sound"), m_detail);
	m_flag_sound->setObjectName(QStringLiteral("sticker_editor_flag_sound"));
	m_flag_big = new QCheckBox(tr("big"), m_detail);
	m_flag_big->setObjectName(QStringLiteral("sticker_editor_flag_big"));
	m_flag_animated = new QCheckBox(tr("animated"), m_detail);
	m_flag_animated->setObjectName(QStringLiteral("sticker_editor_flag_animated"));
	flags->addWidget(m_flag_sound);
	flags->addWidget(m_flag_big);
	flags->addWidget(m_flag_animated);
	flags->addStretch(1);
	m_form->addRow(tr("Also"), flags);

	m_description = new QLineEdit(m_detail);
	m_description->setObjectName(QStringLiteral("sticker_editor_description"));
	m_description->setAccessibleName(tr("What this sticker shows"));
	/* Said in the placeholder: the decoder refuses two stickers in a pack
	 * that say the same thing, and refusing at save without saying so first
	 * is rude. */
	m_description->setPlaceholderText(tr("what this one shows, differently from its neighbours"));
	m_form->addRow(tr("Description"), m_description);

	m_keywords = new QPlainTextEdit(m_detail);
	/* TAB MOVES ON from the box, which would type it (sec 2045). */
	m_keywords->setTabChangesFocus(true);
	m_keywords->setObjectName(QStringLiteral("sticker_editor_keywords"));
	m_keywords->setAccessibleName(tr("Keywords, one per line"));
	m_keywords->setPlaceholderText(tr("one per line -- what somebody might be typing"));
	m_keywords->setMaximumHeight(4 * m_keywords->fontMetrics().height() + 8);
	m_form->addRow(tr("Keywords"), m_keywords);
	right_box->addLayout(m_form);

	/* ---- renditions ---- */
	auto *rend_box = new QGroupBox(tr("Art"), m_detail);
	auto *rend_layout = new QVBoxLayout(rend_box);
	m_renditions = new QListWidget(rend_box);
	m_renditions->setObjectName(QStringLiteral("sticker_editor_renditions"));
	m_renditions->setAccessibleName(tr("The sticker's art"));
	m_renditions->setMaximumHeight(5 * m_renditions->fontMetrics().height() + 8);
	rend_layout->addWidget(m_renditions);
	m_art_button_grid = new QGridLayout();
	m_role = new fzn_combo_box(rend_box);
	m_role->setObjectName(QStringLiteral("sticker_editor_role"));
	m_role->setAccessibleName(tr("Which art the file is"));
	for (const named_value &r : roles)
		m_role->addItem(QString::fromLatin1(r.label), r.value);
	m_add_rendition_button = new QPushButton(tr("Add from file..."), rend_box);
	m_add_rendition_button->setObjectName(QStringLiteral("sticker_editor_add_rendition"));
	m_drop_rendition_button = new QPushButton(tr("Remove art"), rend_box);
	m_drop_rendition_button->setObjectName(QStringLiteral("sticker_editor_remove_rendition"));
	rend_layout->addLayout(m_art_button_grid);
	right_box->addWidget(rend_box);

	/* ---- sound and text box: the two that apply only sometimes ---- */
	auto *audio_row = new QHBoxLayout();
	m_audio_button = new QPushButton(tr("Sound..."), m_detail);
	m_audio_button->setObjectName(QStringLiteral("sticker_editor_audio"));
	m_audio = fzn_plain_label(tr("none"), m_detail);
	m_audio->setObjectName(QStringLiteral("sticker_editor_audio_label"));
	audio_row->addWidget(m_audio_button);
	audio_row->addWidget(m_audio, 1);
	right_box->addLayout(audio_row);

	m_text_grid = new QGridLayout();
	m_text_label = fzn_plain_label(tr("Text box"), m_detail);
	QSpinBox **boxes[] = { &m_text_limit, &m_text_x, &m_text_y, &m_text_w, &m_text_h };
	const char *box_names[] = { "sticker_editor_text_limit", "sticker_editor_text_x", "sticker_editor_text_y",
		                    "sticker_editor_text_w", "sticker_editor_text_h" };
	const char *box_labels[] = { "limit", "x", "y", "w", "h" };
	/* Terse for the eye; what is spoken spells them out. */
	const char *box_spoken[] = { QT_TR_NOOP("character limit"), QT_TR_NOOP("left"), QT_TR_NOOP("top"),
		                     QT_TR_NOOP("width"), QT_TR_NOOP("height") };
	for (int i = 0; i < 5; i++) {
		*boxes[i] = new QSpinBox(m_detail);
		(*boxes[i])->setObjectName(QString::fromLatin1(box_names[i]));
		(*boxes[i])->setRange(0, 65535);
		(*boxes[i])->setPrefix(QString::fromLatin1(box_labels[i]) + QStringLiteral(" "));
		(*boxes[i])->setAccessibleName(tr("Text box %1").arg(tr(box_spoken[i])));
	}
	right_box->addLayout(m_text_grid);

	/* THE BOX ON THE ART: LINE's custom-text packs show where the words go
	 * only by placeholder asterisks painted into the art, so a box is found
	 * by looking. The fill covers the placeholder, picked from the art's own
	 * colour rather than matched by eye in a dialog. */
	m_text_canvas = new fzn_text_box_canvas(m_detail);
	m_text_canvas->setObjectName(QStringLiteral("sticker_editor_text_canvas"));
	right_box->addWidget(m_text_canvas);
	auto *fill_row = new QHBoxLayout();
	m_text_fill = new QLineEdit(m_detail);
	m_text_fill->setObjectName(QStringLiteral("sticker_editor_text_fill"));
	m_text_fill->setPlaceholderText(tr("fill RRGGBBAA, or none"));
	m_text_fill->setAccessibleName(tr("Text box fill, as red, green, blue and opacity in hex"));
	m_text_fill->setValidator(
	        new QRegularExpressionValidator(QRegularExpression(QStringLiteral("[0-9A-Fa-f]{0,8}")), m_text_fill));
	m_text_pick = new QPushButton(tr("Pick fill from art"), m_detail);
	m_text_pick->setObjectName(QStringLiteral("sticker_editor_text_pick"));
	m_text_pick->setCheckable(true);
	fill_row->addWidget(m_text_fill, 1);
	fill_row->addWidget(m_text_pick);
	right_box->addLayout(fill_row);
	auto *ink_row = new QHBoxLayout();
	m_text_ink = new QLineEdit(m_detail);
	m_text_ink->setObjectName(QStringLiteral("sticker_editor_text_ink"));
	m_text_ink->setPlaceholderText(tr("ink RRGGBBAA, or the client's"));
	m_text_ink->setAccessibleName(tr("Text ink, as red, green, blue and opacity in hex"));
	m_text_ink->setValidator(
	        new QRegularExpressionValidator(QRegularExpression(QStringLiteral("[0-9A-Fa-f]{0,8}")), m_text_ink));
	m_text_pick_ink = new QPushButton(tr("Pick ink from art"), m_detail);
	m_text_pick_ink->setObjectName(QStringLiteral("sticker_editor_text_pick_ink"));
	m_text_pick_ink->setCheckable(true);
	m_text_angle = new QSpinBox(m_detail);
	m_text_angle->setObjectName(QStringLiteral("sticker_editor_text_angle"));
	m_text_angle->setRange(0, 359);
	m_text_angle->setWrapping(true);
	m_text_angle->setPrefix(tr("turn "));
	m_text_angle->setSuffix(QStringLiteral("°"));
	m_text_angle->setAccessibleName(tr("Text box turn, degrees clockwise"));
	ink_row->addWidget(m_text_ink, 1);
	ink_row->addWidget(m_text_pick_ink);
	ink_row->addWidget(m_text_angle);
	right_box->addLayout(ink_row);
	m_text_try = new QLineEdit(m_detail);
	m_text_try->setObjectName(QStringLiteral("sticker_editor_text_try"));
	m_text_try->setPlaceholderText(tr("try some words in the box"));
	m_text_try->setAccessibleName(tr("Words to try in the text box; not kept in the pack"));
	right_box->addWidget(m_text_try);
	right_box->addStretch(1);

	/* ---- open, save, build ---- */
	m_bottom_box = new QWidget(this);
	m_bottom_grid = new QGridLayout(m_bottom_box);
	fzn_no_margins(m_bottom_grid);
	m_open_button = new QPushButton(tr("Open spec..."), m_bottom_box);
	m_open_button->setObjectName(QStringLiteral("sticker_editor_open"));
	m_save_button = new QPushButton(tr("Save spec..."), m_bottom_box);
	m_save_button->setObjectName(QStringLiteral("sticker_editor_save"));
	m_build_button = new QPushButton(tr("Build pack"), m_bottom_box);
	m_build_button->setObjectName(QStringLiteral("sticker_editor_build"));
	m_build_button->setAccessibleDescription(tr("Builds the pack from these stickers and their art, and keeps it"));
	m_status = fzn_plain_label(m_bottom_box);
	qtkit_announce_changes(m_status);
	m_status->setObjectName(QStringLiteral("sticker_editor_status"));
	m_status->setTextInteractionFlags(Qt::TextSelectableByMouse);
	m_status->setWordWrap(true);

	/* ---- the two arrangements: a stack of a page and a stack ---- */
	m_desktop_page = new QWidget(this);
	auto *desktop_layout = new QVBoxLayout(m_desktop_page);
	m_split = new QSplitter(Qt::Horizontal, m_desktop_page);
	m_split->setObjectName(QStringLiteral("sticker_editor_split"));
	desktop_layout->addWidget(m_split, 1);

	m_mobile_pack_page = new QWidget(this);
	m_mobile_pack_page->setObjectName(QStringLiteral("sticker_editor_pack_page"));
	new QVBoxLayout(m_mobile_pack_page);

	m_mobile_detail_page = new QWidget(this);
	m_mobile_detail_page->setObjectName(QStringLiteral("sticker_editor_detail_page"));
	auto *detail_page_layout = new QVBoxLayout(m_mobile_detail_page);
	auto *back_row = new QHBoxLayout();
	auto *back_button = new QPushButton(QStringLiteral("<"), m_mobile_detail_page);
	back_button->setObjectName(QStringLiteral("sticker_editor_back"));
	back_button->setAccessibleName(tr("Back to the pack"));
	m_detail_title = fzn_plain_label(m_mobile_detail_page);
	m_detail_title->setObjectName(QStringLiteral("sticker_editor_detail_title"));
	/* PLAIN TEXT: a description is a peer's (a pack shared to a group), and
	 * a QLabel would draw markup in it. */
	m_detail_title->setTextFormat(Qt::PlainText);
	back_row->addWidget(back_button);
	back_row->addWidget(m_detail_title, 1);
	detail_page_layout->addLayout(back_row);

	m_mobile_nav = new QStackedWidget(this);
	m_mobile_nav->addWidget(m_mobile_pack_page);
	m_mobile_nav->addWidget(m_mobile_detail_page);

	/* THE DESKTOP PAGE SCROLLS rather than holding the editor wide (sec
	 * 1568): a host's layout never makes a widget narrower than its
	 * minimum, so a desktop arrangement 705 px wide kept a phone's editor
	 * from ever being resized under sec 1271's line -- and so from ever
	 * taking its phone arrangement. */
	m_desktop_scroll = new QScrollArea(this);
	m_desktop_scroll->setObjectName(QStringLiteral("sticker_editor_desktop_scroll"));
	m_desktop_scroll->setWidgetResizable(true);
	m_desktop_scroll->setFrameShape(QFrame::NoFrame);
	m_desktop_scroll->setWidget(m_desktop_page);
	m_modes = new QStackedWidget(this);
	m_modes->addWidget(m_desktop_scroll);
	m_modes->addWidget(m_mobile_nav);

	auto *outer = new QVBoxLayout(this);
	outer->addWidget(m_modes);

	/* NOT WHILE THE LIST IS REBUILT: its clear() moves the row to none, and
	 * loading none disabled the field being typed in, so one character went
	 * in and the focus went away (softkeys' session, 2026-12-24: "abc" gave
	 * "a"). Whoever rebuilds loads what it means to, if anything. */
	connect(m_stickers, &QListWidget::currentRowChanged, [this](int) {
		if (!m_loading)
			load_selected_into_widgets();
	});
	/* DRILLING IN IS BOUND TO THE CLICK, not the selection: the selection
	 * also moves when the list is rebuilt, and a page that jumped then would
	 * take the screen from somebody who had not asked to go anywhere. */
	connect(m_stickers, &QListWidget::itemClicked, [this](QListWidgetItem *item) {
		if (m_layout == layout_mode::mobile && item)
			show_detail_page();
	});
	/* A screen reader's double tap moves neither: both, as a tap would. */
	qtkit_choose_by_screen_reader(m_stickers, [this](const QModelIndex &at) {
		m_stickers->setCurrentRow(at.row());
		if (m_layout == layout_mode::mobile && m_stickers->currentItem())
			show_detail_page();
	});
	connect(back_button, &QPushButton::clicked, [this]() { show_pack_page(); });
	connect(add_button, &QPushButton::clicked, [this]() { add_sticker(); });
	connect(remove_button, &QPushButton::clicked, [this]() { remove_selected_sticker(); });
	connect(m_folder_button, &QPushButton::clicked, [this]() {
		const QString dir = QFileDialog::getExistingDirectory(this, tr("Where this pack's spec lives"), m_folder);
		if (!dir.isEmpty())
			set_pack_folder(dir);
	});
	connect(m_add_rendition_button, &QPushButton::clicked, [this]() {
		const QString file = QFileDialog::getOpenFileName(
		        this, tr("Art for this sticker"), m_folder,
		        qtkit_name_filter(tr("Sticker art (*.png *.apng *.webp *.json);;Every file (*)")));
		QString error;
		if (!file.isEmpty() && !add_rendition((uint8_t)m_role->currentData().toInt(), file, &error))
			set_status(error, true);
	});
	connect(m_drop_rendition_button, &QPushButton::clicked, [this]() { remove_selected_rendition(); });
	connect(m_audio_button, &QPushButton::clicked, [this]() {
		const QString file = QFileDialog::getOpenFileName(this, tr("Sound for this sticker"), m_folder);
		QString error;
		if (!file.isEmpty() && !set_audio(file, &error))
			set_status(error, true);
	});
	connect(m_open_button, &QPushButton::clicked, [this]() {
		const QString path = QFileDialog::getOpenFileName(this, tr("Open a pack spec"), m_folder,
		                                                  qtkit_name_filter(tr("Pack spec (*.spec *.txt);;Every file (*)")));
		QString error;
		if (!path.isEmpty() && !open_spec(path, &error))
			set_status(error, true);
	});
	connect(m_save_button, &QPushButton::clicked, [this]() {
		/* Named even with no folder yet: Android's picker, offered no name,
		 * makes a document called "(invalid)". */
		const QString path = QFileDialog::getSaveFileName(
		        this, tr("Save this pack's spec"),
		        m_folder.isEmpty() ? QStringLiteral("pack.spec") : m_folder + QStringLiteral("/pack.spec"),
		        qtkit_name_filter(tr("Pack spec (*.spec *.txt);;Every file (*)")));
		QString error;
		if (!path.isEmpty() && !save_spec(path, &error))
			set_status(error, true);
	});
	connect(m_build_button, &QPushButton::clicked, [this]() {
		QString root, error;
		if (!build_pack(&root, &error))
			set_status(error, true);
	});

	connect(m_pack_name, &QLineEdit::textChanged, [this]() { fields_edited(); });
	connect(m_description, &QLineEdit::textChanged, [this]() { fields_edited(); });
	connect(m_keywords, &QPlainTextEdit::textChanged, [this]() { fields_edited(); });
	connect(m_id, &QLineEdit::textChanged, [this]() { fields_edited(); });
	for (QSpinBox *b : { m_text_limit, m_text_x, m_text_y, m_text_w, m_text_h, m_text_angle })
		connect(b, QOverload<int>::of(&QSpinBox::valueChanged), [this]() { fields_edited(); });
	connect(m_kind, QOverload<int>::of(&QComboBox::currentIndexChanged), [this]() { kind_changed(); });
	m_text_canvas->on_box_drawn([this](const QRect &box) { box_drawn(box); });
	m_text_canvas->on_colour_picked([this](const QColor &colour) { colour_picked(colour); });
	/* One pick at a time: the canvas takes the next click for whichever
	 * button is down, and pressing one lets the other go. */
	connect(m_text_pick, &QPushButton::toggled, [this](bool on) {
		if (on)
			m_text_pick_ink->setChecked(false);
		m_text_canvas->set_picking(on || m_text_pick_ink->isChecked());
	});
	connect(m_text_pick_ink, &QPushButton::toggled, [this](bool on) {
		if (on)
			m_text_pick->setChecked(false);
		m_text_canvas->set_picking(on || m_text_pick->isChecked());
	});
	connect(m_text_fill, &QLineEdit::textChanged, [this]() { fields_edited(); });
	connect(m_text_ink, &QLineEdit::textChanged, [this]() { fields_edited(); });
	connect(m_text_try, &QLineEdit::textChanged, [this]() { refresh_text_canvas(); });
	for (QCheckBox *c : { m_flag_sound, m_flag_big, m_flag_animated })
		connect(c, &QCheckBox::toggled, [this]() { kind_changed(); });

	apply_layout();
	load_selected_into_widgets();
}

fzn_sticker_editor_view::~fzn_sticker_editor_view() { delete m_rpc; }

void fzn_sticker_editor_view::repoint()
{
	const size_t count = m_entries.size();
	const fzn_sticker_manifest_t keep = m_manifest;

	fzn_rpc_sticker_manifest_init(&m_manifest, m_entries.empty() ? nullptr : m_entries.data(), count);
	memcpy(m_manifest.name, keep.name, sizeof(keep.name));
	m_manifest.name_len = keep.name_len;
	m_manifest.line_package = keep.line_package;
	m_manifest.count = count;
}

/* A PHONE'S WIDTH, sec 1271's line or as the host pins it. */
void fzn_sticker_editor_view::resizeEvent(QResizeEvent *event)
{
	QWidget::resizeEvent(event);
	set_layout_mode(fzn_phone_layout(event->size().width()) ? layout_mode::mobile : layout_mode::desktop);
}

void fzn_sticker_editor_view::set_layout_mode(layout_mode m)
{
	if (m == m_layout)
		return;
	m_layout = m;
	apply_layout();
}

/* THE PAGE NOT SHOWN IS IGNORED FOR SIZE: a QStackedWidget is as wide as its
 * widest page whether or not it shows, and the desktop page held a phone's
 * Stickers tab sideways by half a cover screen. */
void fzn_sticker_editor_view::show_mode_page(QWidget *shown, QWidget *hidden)
{
	hidden->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Ignored);
	shown->setSizePolicy(QSizePolicy::Preferred, QSizePolicy::Preferred);
	m_modes->setCurrentWidget(shown);
}

/* THE FOCUS STAYS WHERE IT WAS across a turn: the widgets change parent, and
 * a field moved loses it, so a phone turned while typing took the field away
 * -- and on a phone the sticker's page is shown again if it was in it. */
void fzn_sticker_editor_view::apply_layout()
{
	QWidget *const had = QApplication::focusWidget();
	const QPointer<QWidget> focus = had && isAncestorOf(had) ? had : nullptr;

	arrange_layout(focus && m_detail->isAncestorOf(focus));
	if (focus && focus->isVisible() && !focus->hasFocus())
		focus->setFocus(Qt::OtherFocusReason);
}

void fzn_sticker_editor_view::arrange_layout(bool detail_had_focus)
{
	if (m_layout == layout_mode::desktop) {
		/* The pack across the top, the two halves side by side, the acts
		 * along the bottom. */
		auto *page = qobject_cast<QVBoxLayout *>(m_desktop_page->layout());
		page->insertWidget(0, m_pack_box);
		m_split->addWidget(m_list_side);
		/* Out of the scroll area first, which would still own it. */
		if (m_detail_scroll && m_detail_scroll->widget() == m_detail)
			m_detail_scroll->takeWidget();
		m_split->addWidget(m_detail);
		m_split->setStretchFactor(1, 1);
		page->addWidget(m_bottom_box);
		m_form->setRowWrapPolicy(QFormLayout::DontWrapRows);
		arrange_pack_row();
		arrange_bottom_row();
		arrange_text_row();
		arrange_art_buttons();
		show_mode_page(m_desktop_scroll, m_mobile_nav);
		return;
	}
	/* THE PACK IS THE SCREEN, and a sticker opens over it; the list takes
	 * the stretch, so the page reads as a list. */
	auto *pack_page = qobject_cast<QVBoxLayout *>(m_mobile_pack_page->layout());
	pack_page->addWidget(m_pack_box);
	pack_page->addWidget(m_list_side, 1);
	pack_page->addWidget(m_bottom_box);
	/* THE DETAIL PAGE SCROLLS, which also keeps the pack page narrow: eleven
	 * fields' minimum width would reach the page next door. */
	auto *detail_page = qobject_cast<QVBoxLayout *>(m_mobile_detail_page->layout());
	if (!m_detail_scroll) {
		m_detail_scroll = new QScrollArea(m_mobile_detail_page);
		m_detail_scroll->setObjectName(QStringLiteral("sticker_editor_detail_scroll"));
		m_detail_scroll->setWidgetResizable(true);
		m_detail_scroll->setFrameShape(QFrame::NoFrame);
		detail_page->addWidget(m_detail_scroll, 1);
	}
	m_detail_scroll->setWidget(m_detail);
	/* LABELS ABOVE THEIR FIELDS, on the one form: beside them, a phone's
	 * description box is too narrow to read. */
	m_form->setRowWrapPolicy(QFormLayout::WrapAllRows);
	arrange_pack_row();
	arrange_bottom_row();
	arrange_text_row();
	arrange_art_buttons();
	show_mode_page(m_mobile_nav, m_desktop_scroll);
	show_pack_page();
	if (detail_had_focus)
		show_detail_page();
}

/* THE PACK ROW IN TWO LINES, in both arrangements: four controls on one
 * line held a phone's page wider than the screen, and on an 80-column
 * terminal -- a desktop's width by sec 1271's line -- squeezed the name's
 * own label to "Pack nam" (the qtty render gate, sec 1568). */
void fzn_sticker_editor_view::arrange_pack_row()
{
	for (QWidget *w : { (QWidget *)m_pack_label, (QWidget *)m_pack_name, (QWidget *)m_folder_button,
	                    (QWidget *)m_folder_label })
		m_pack_grid->removeWidget(w);
	m_pack_grid->addWidget(m_pack_label, 0, 0);
	m_pack_grid->addWidget(m_pack_name, 0, 1);
	m_pack_grid->addWidget(m_folder_button, 1, 0);
	m_pack_grid->addWidget(m_folder_label, 1, 1);
	m_pack_grid->setColumnStretch(1, 1);
}

/* The acts; on a phone the status line goes under them, where it can be read. */
void fzn_sticker_editor_view::arrange_bottom_row()
{
	for (QWidget *w : { (QWidget *)m_open_button, (QWidget *)m_save_button, (QWidget *)m_build_button,
	                    (QWidget *)m_status })
		m_bottom_grid->removeWidget(w);
	m_bottom_grid->addWidget(m_open_button, 0, 0);
	m_bottom_grid->addWidget(m_save_button, 0, 1);
	if (m_layout == layout_mode::desktop) {
		m_bottom_grid->addWidget(m_build_button, 0, 2);
		m_bottom_grid->addWidget(m_status, 0, 3);
		m_bottom_grid->setColumnStretch(3, 1);
	} else {
		m_bottom_grid->addWidget(m_build_button, 1, 0, 1, 2);
		m_bottom_grid->addWidget(m_status, 2, 0, 1, 2);
		m_bottom_grid->setColumnStretch(3, 0);
	}
}

/* Five spin boxes in a row WRAP on a phone, two to a row, rather than
 * shrinking to boxes nobody can hit. */
void fzn_sticker_editor_view::arrange_text_row()
{
	QWidget *cells[] = { m_text_label, m_text_limit, m_text_x, m_text_y, m_text_w, m_text_h };

	for (QWidget *w : cells)
		m_text_grid->removeWidget(w);
	if (m_layout == layout_mode::desktop) {
		for (int i = 0; i < 6; i++)
			m_text_grid->addWidget(cells[i], 0, i);
		m_text_grid->setColumnStretch(6, 1);
		return;
	}
	m_text_grid->addWidget(m_text_label, 0, 0, 1, 2);
	for (int i = 1; i < 6; i++)
		m_text_grid->addWidget(cells[i], 1 + (i - 1) / 2, (i - 1) % 2);
	m_text_grid->setColumnStretch(6, 0);
}

void fzn_sticker_editor_view::arrange_art_buttons()
{
	QWidget *cells[] = { m_role, m_add_rendition_button, m_drop_rendition_button };

	for (QWidget *w : cells)
		m_art_button_grid->removeWidget(w);
	if (m_layout == layout_mode::desktop) {
		for (int i = 0; i < 3; i++)
			m_art_button_grid->addWidget(cells[i], 0, i);
		m_art_button_grid->setColumnStretch(3, 1);
		return;
	}
	m_art_button_grid->addWidget(m_role, 0, 0);
	m_art_button_grid->addWidget(m_add_rendition_button, 0, 1);
	m_art_button_grid->addWidget(m_drop_rendition_button, 1, 0, 1, 2);
	m_art_button_grid->setColumnStretch(3, 0);
}

bool fzn_sticker_editor_view::showing_detail() const
{
	return m_layout == layout_mode::mobile && m_mobile_nav->currentIndex() == 1;
}

void fzn_sticker_editor_view::show_pack_page()
{
	if (m_layout == layout_mode::mobile)
		m_mobile_nav->setCurrentIndex(0);
}

void fzn_sticker_editor_view::show_detail_page()
{
	const fzn_sticker_entry_t *e = selected_entry();

	if (m_layout != layout_mode::mobile || !e)
		return;
	/* THE TITLE SAYS WHICH, since the list that would is not on screen, and
	 * by place rather than id, which is often still to be derived. */
	const QString desc = e->description_len ? QString::fromUtf8(e->description, (int)e->description_len)
	                                        : tr("(no description)");
	m_detail_title->setText(QStringLiteral("%1 - %2").arg(e - m_manifest.entries + 1).arg(desc));
	m_mobile_nav->setCurrentIndex(1);
}

QString fzn_sticker_editor_view::status() const { return m_status->text(); }

void fzn_sticker_editor_view::set_status(const QString &text, bool is_error)
{
	m_status->setText(text);
	/* Named rather than coloured only: a colour is invisible to a screen
	 * reader. */
	m_status->setProperty("is_error", is_error);
	if (m_log && !text.isEmpty())
		m_log(text);
}

fzn_sticker_entry_t *fzn_sticker_editor_view::selected_entry()
{
	const int row = m_stickers->currentRow();
	return row < 0 || (size_t)row >= m_manifest.count ? nullptr : &m_manifest.entries[row];
}

const fzn_sticker_entry_t *fzn_sticker_editor_view::selected_entry() const
{
	return const_cast<fzn_sticker_editor_view *>(this)->selected_entry();
}

void fzn_sticker_editor_view::set_pack_folder(const QString &dir)
{
	m_folder = dir;
	m_canvas_art_path.clear(); /* the same name may be other art now */
	m_folder_label->setText(dir.isEmpty() ? tr("no folder yet") : shown_path(dir));
	m_folder_label->setToolTip(dir);
}

void fzn_sticker_editor_view::add_sticker()
{
	/* No cap, and no id: the node derives one from the art, so a removed
	 * sticker's id never comes back on a different picture. */
	fzn_sticker_entry_t e;

	memset(&e, 0, sizeof e);
	e.type = FZN_STICKER_STATIC;
	m_entries.push_back(e);
	repoint();
	rebuild_sticker_list();
	m_stickers->setCurrentRow((int)m_manifest.count - 1);
}

void fzn_sticker_editor_view::remove_selected_sticker()
{
	const int row = m_stickers->currentRow();

	if (row < 0 || (size_t)row >= m_manifest.count)
		return;
	m_entries.erase(m_entries.begin() + row);
	repoint();
	rebuild_sticker_list();
	m_stickers->setCurrentRow(m_manifest.count == 0 ? -1 : qMin(row, (int)m_manifest.count - 1));
	load_selected_into_widgets();
}

void fzn_sticker_editor_view::rebuild_sticker_list()
{
	const int keep = m_stickers->currentRow();
	const bool was_loading = m_loading;

	m_loading = true;
	m_stickers->clear();
	for (size_t i = 0; i < m_manifest.count; i++) {
		const fzn_sticker_entry_t &e = m_manifest.entries[i];
		const QString desc = e.description_len ? QString::fromUtf8(e.description, (int)e.description_len)
		                                       : tr("(no description)");
		m_stickers->addItem(QStringLiteral("%1  %2").arg(i + 1).arg(desc));
	}
	if (keep >= 0 && keep < m_stickers->count())
		m_stickers->setCurrentRow(keep);
	m_loading = was_loading;
}

void fzn_sticker_editor_view::rebuild_rendition_list()
{
	const fzn_sticker_entry_t *e = selected_entry();

	m_renditions->clear();
	for (size_t i = 0; e && i < e->rendition_count; i++) {
		const fzn_sticker_rendition_t &r = e->renditions[i];
		m_renditions->addItem(QStringLiteral("%1  %2  %3x%4  %5")
		                              .arg(QString::fromLatin1(role_label(r.role)),
		                                   QString::fromLatin1(format_label(r.format)))
		                              .arg(r.width)
		                              .arg(r.height)
		                              .arg(QString::fromUtf8(r.path, (int)r.path_len)));
	}
}

void fzn_sticker_editor_view::load_selected_into_widgets()
{
	fzn_sticker_entry_t *e = selected_entry();
	const bool have = e != nullptr;

	m_loading = true;
	for (QWidget *w : { (QWidget *)m_id, (QWidget *)m_kind, (QWidget *)m_description, (QWidget *)m_keywords,
	                    (QWidget *)m_renditions, (QWidget *)m_role })
		w->setEnabled(have);
	if (!have) {
		m_id->clear();
		m_description->clear();
		m_keywords->clear();
		m_renditions->clear();
		m_audio->setText(tr("none"));
		m_text_fill->clear();
		m_text_ink->clear();
		m_text_angle->setValue(0);
		m_loading = false;
		apply_field_rules();
		refresh_text_canvas();
		return;
	}
	m_id->setText(e->id ? QString::number((qulonglong)e->id) : QString());
	for (int i = 0; i < m_kind->count(); i++)
		if (m_kind->itemData(i).toInt() == e->type)
			m_kind->setCurrentIndex(i);
	m_flag_sound->setChecked((e->flags & FZN_STICKER_FLAG_SOUND) != 0);
	m_flag_big->setChecked((e->flags & FZN_STICKER_FLAG_BIG) != 0);
	m_flag_animated->setChecked((e->flags & FZN_STICKER_FLAG_ANIMATED) != 0);
	m_description->setText(QString::fromUtf8(e->description, (int)e->description_len));
	QStringList words;
	for (size_t i = 0; i < e->keyword_count; i++)
		words << QString::fromUtf8(e->keywords[i], (int)e->keyword_lens[i]);
	m_keywords->setPlainText(words.join(QLatin1Char('\n')));
	m_audio->setText(e->audio_path_len ? QString::fromUtf8(e->audio_path, (int)e->audio_path_len) : tr("none"));
	m_text_limit->setValue(e->text_limit);
	m_text_x->setValue(e->text_x);
	m_text_y->setValue(e->text_y);
	m_text_w->setValue(e->text_w);
	m_text_h->setValue(e->text_h);
	m_text_fill->setText(e->text_fill ? QStringLiteral("%1").arg(e->text_fill, 8, 16, QLatin1Char('0')).toUpper()
	                                  : QString());
	m_text_ink->setText(e->text_ink ? QStringLiteral("%1").arg(e->text_ink, 8, 16, QLatin1Char('0')).toUpper()
	                                : QString());
	m_text_angle->setValue(e->text_turn);
	rebuild_rendition_list();
	m_loading = false;
	apply_field_rules();
	refresh_text_canvas();
}

void fzn_sticker_editor_view::commit_widgets_into_selected()
{
	if (m_loading)
		return;
	if (!set_bounded(m_manifest.name, &m_manifest.name_len, FZN_STICKER_NAME_MAX, m_pack_name->text().toUtf8()))
		set_status(tr("that pack name is too long"), true);
	fzn_sticker_entry_t *e = selected_entry();
	if (!e)
		return;
	/* Out of range reads as none, and the node derives one. */
	bool fits = false;
	const qulonglong id = m_id->text().toULongLong(&fits);
	e->id = fits ? (uint64_t)id : 0;
	e->type = (uint8_t)m_kind->currentData().toInt();
	uint16_t flags = 0;
	if (m_flag_sound->isChecked())
		flags |= FZN_STICKER_FLAG_SOUND;
	if (m_flag_big->isChecked())
		flags |= FZN_STICKER_FLAG_BIG;
	if (m_flag_animated->isChecked())
		flags |= FZN_STICKER_FLAG_ANIMATED;
	e->flags = flags;
	if (!set_bounded(e->description, &e->description_len, FZN_STICKER_DESC_MAX, m_description->text().toUtf8()))
		set_status(tr("that description is longer than a pack can carry (%1 bytes)").arg(FZN_STICKER_DESC_MAX),
		           true);
	e->keyword_count = 0;
	for (const QString &line : m_keywords->toPlainText().split(QLatin1Char('\n'))) {
		const QString word = line.trimmed();
		if (word.isEmpty())
			continue;
		if (e->keyword_count >= FZN_STICKER_KEYWORDS_MAX) {
			set_status(tr("only the first %1 keywords are kept").arg(FZN_STICKER_KEYWORDS_MAX), true);
			break;
		}
		const size_t k = e->keyword_count;
		if (!set_bounded(e->keywords[k], &e->keyword_lens[k], FZN_STICKER_KEYWORD_MAX, word.toUtf8())) {
			set_status(tr("the keyword \"%1\" is too long").arg(word), true);
			continue;
		}
		e->keyword_count++;
	}
	e->text_limit = (uint16_t)m_text_limit->value();
	e->text_x = (uint16_t)m_text_x->value();
	e->text_y = (uint16_t)m_text_y->value();
	e->text_w = (uint16_t)m_text_w->value();
	e->text_h = (uint16_t)m_text_h->value();
	/* A colour half typed is left as it was, rather than read as another;
	 * it lands with the eighth digit. */
	const QString fill = m_text_fill->text(), ink = m_text_ink->text();
	if (fill.isEmpty())
		e->text_fill = 0;
	else if (fill.size() == 8)
		e->text_fill = fill.toUInt(nullptr, 16);
	if (ink.isEmpty())
		e->text_ink = 0;
	else if (ink.size() == 8)
		e->text_ink = ink.toUInt(nullptr, 16);
	e->text_turn = (uint16_t)m_text_angle->value();
}

/* EVERY RULE FROM THE FORMAT'S TABLE, fzn_sticker_field_applies: an editor,
 * a validator and an importer asking one question in one place. */
void fzn_sticker_editor_view::apply_field_rules()
{
	const fzn_sticker_entry_t *e = selected_entry();
	const uint8_t type = e ? e->type : 0;
	const uint16_t flags = e ? e->flags : 0;
	const bool have = e != nullptr;

	m_flag_animated->setEnabled(have && fzn_sticker_field_applies(type, flags, FZN_STICKER_FIELD_FLAG_ANIMATED));
	m_flag_big->setEnabled(have && fzn_sticker_field_applies(type, flags, FZN_STICKER_FIELD_FLAG_BIG));
	m_flag_sound->setEnabled(have);
	const bool audio = have && fzn_sticker_field_applies(type, flags, FZN_STICKER_FIELD_AUDIO);
	m_audio_button->setEnabled(audio);
	m_audio->setEnabled(audio);
	const bool text = have && fzn_sticker_field_applies(type, flags, FZN_STICKER_FIELD_TEXT_BOX);
	for (QSpinBox *b : { m_text_limit, m_text_x, m_text_y, m_text_w, m_text_h })
		b->setEnabled(text);
	for (QWidget *w : { (QWidget *)m_text_canvas, (QWidget *)m_text_fill, (QWidget *)m_text_pick,
	                    (QWidget *)m_text_ink, (QWidget *)m_text_pick_ink, (QWidget *)m_text_angle,
	                    (QWidget *)m_text_try })
		w->setVisible(text);
	if (!text) {
		m_text_pick->setChecked(false);
		m_text_pick_ink->setChecked(false);
	}
	/* THE POPUP ROLE DISABLED, not removed: a list whose entries move as the
	 * kind changes is one nobody can learn. */
	const bool popup = have && fzn_sticker_field_applies(type, flags, FZN_STICKER_FIELD_ROLE_POPUP);
	for (int i = 0; i < m_role->count(); i++) {
		if (m_role->itemData(i).toInt() != FZN_STICKER_POPUP_ART)
			continue;
		auto *model = qobject_cast<QStandardItemModel *>(m_role->model());
		if (model && model->item(i))
			model->item(i)->setEnabled(popup);
		if (!popup && m_role->currentIndex() == i)
			m_role->setCurrentIndex(0);
	}
}

void fzn_sticker_editor_view::fields_edited()
{
	if (m_loading)
		return;
	commit_widgets_into_selected();
	rebuild_sticker_list();
	refresh_text_canvas();
	/* The phone's title carries the description, so it follows the field. */
	if (showing_detail())
		show_detail_page();
}

void fzn_sticker_editor_view::kind_changed()
{
	if (m_loading)
		return;
	commit_widgets_into_selected();
	apply_field_rules();
	rebuild_sticker_list();
	refresh_text_canvas();
}

void fzn_sticker_editor_view::refresh_text_canvas()
{
	const fzn_sticker_entry_t *e = selected_entry();

	if (!e || !m_text_canvas->isVisibleTo(this)) {
		m_canvas_art_path.clear();
		m_text_canvas->set_art(QImage());
		return;
	}
	/* THE MAIN RENDITION'S PIXELS, the space the box is in -- the rendition
	 * fzn_sticker_with_text scales the box from, so the box drawn here is
	 * the one the chat draws; scaled to the manifest's size should they
	 * disagree. */
	const fzn_sticker_rendition_t *r = fzn_sticker_pick(e, FZN_STICKER_MAIN);
	const QString path =
	        r && !m_folder.isEmpty() ? QDir(m_folder).filePath(QString::fromUtf8(r->path, (int)r->path_len)) : QString();
	if (path != m_canvas_art_path) {
		m_canvas_art_path = path;
		QImage art = path.isEmpty() ? QImage() : QImage(path);
		if (!art.isNull() && r->width && r->height && art.size() != QSize(r->width, r->height))
			art = art.scaled(r->width, r->height, Qt::IgnoreAspectRatio, Qt::SmoothTransformation);
		m_text_canvas->set_art(art.convertToFormat(QImage::Format_ARGB32));
	}
	m_text_canvas->set_box(QRect(e->text_x, e->text_y, e->text_w, e->text_h), e->text_turn);
	/* Words tried, or the fill alone, so the placeholder is seen covered. */
	const QString words = m_text_try->text().isEmpty() ? QStringLiteral(" ") : m_text_try->text();
	const QImage art = m_text_canvas->art();
	m_text_canvas->set_preview(art.isNull() ? QPixmap() : fzn_sticker_with_text(QPixmap::fromImage(art), e, words));
}

void fzn_sticker_editor_view::box_drawn(const QRect &box)
{
	/* The four fields follow as one edit, not four half-moved boxes. */
	m_loading = true;
	m_text_x->setValue(box.x());
	m_text_y->setValue(box.y());
	m_text_w->setValue(box.width());
	m_text_h->setValue(box.height());
	m_loading = false;
	fields_edited();
}

void fzn_sticker_editor_view::colour_picked(const QColor &colour)
{
	QLineEdit *into = m_text_pick_ink->isChecked() ? m_text_ink : m_text_fill;
	const uint32_t rgba = (uint32_t)colour.red() << 24 | (uint32_t)colour.green() << 16
	                      | (uint32_t)colour.blue() << 8 | (uint32_t)colour.alpha();

	m_text_pick->setChecked(false);
	m_text_pick_ink->setChecked(false);
	into->setText(QStringLiteral("%1").arg(rgba, 8, 16, QLatin1Char('0')).toUpper());
}

bool fzn_sticker_editor_view::add_rendition(uint8_t role, const QString &file, QString *error_out)
{
	fzn_sticker_entry_t *e = selected_entry();
	const QFileInfo info(file);

	if (!e) {
		if (error_out)
			*error_out = tr("no sticker is selected");
		return false;
	}
	if (!is_nameable_file(info)) {
		if (error_out)
			*error_out = tr("that is not a file this pack can name (%1) -- a spec carries a path, and the "
			                "picker returned something else")
			                     .arg(file);
		return false;
	}
	/* The first file picked settles where the spec lives: nearly always the
	 * folder meant, and better than a dialog asking first. */
	if (m_folder.isEmpty())
		set_pack_folder(info.absolutePath());
	const QString relative = QDir(m_folder).relativeFilePath(info.absoluteFilePath());
	/* A PATH LEAVING THE FOLDER cannot be written: the spec's paths are the
	 * pack's, and a pack naming a file outside itself unpacks anywhere. */
	if (relative.startsWith(QStringLiteral("../")) || relative == QStringLiteral("..")
	    || QDir::isAbsolutePath(relative)) {
		if (error_out)
			*error_out = tr("that file is outside the pack folder (%1) -- move it in, or choose a different "
			                "folder")
			                     .arg(m_folder);
		return false;
	}
	if ((size_t)relative.toUtf8().size() > FZN_STICKER_PATH_MAX) {
		if (error_out)
			*error_out = tr("that path is too long for a pack (over %1 bytes)").arg(FZN_STICKER_PATH_MAX);
		return false;
	}
	const fzn_sticker_art_info art = fzn_sticker_inspect_art(file);
	if (!art.usable) {
		if (error_out)
			*error_out = art.reason;
		return false;
	}
	/* ONE RENDITION PER ROLE: another file for the same slot replaces it. */
	fzn_sticker_rendition_t *slot = nullptr;
	for (size_t i = 0; i < e->rendition_count; i++)
		if (e->renditions[i].role == role)
			slot = &e->renditions[i];
	if (!slot) {
		if (e->rendition_count >= FZN_STICKER_RENDITIONS_MAX) {
			if (error_out)
				*error_out = tr("this sticker already carries the most art it can (%1)")
				                     .arg(FZN_STICKER_RENDITIONS_MAX);
			return false;
		}
		slot = &e->renditions[e->rendition_count++];
	}
	memset(slot, 0, sizeof *slot);
	slot->role = role;
	slot->format = art.format;
	slot->width = (uint16_t)art.width;
	slot->height = (uint16_t)art.height;
	set_bounded(slot->path, &slot->path_len, FZN_STICKER_PATH_MAX, relative.toUtf8());
	rebuild_rendition_list();
	refresh_text_canvas();
	set_status(tr("added %1 as the %2 art, %3x%4")
	                   .arg(relative, QString::fromLatin1(role_label(role)))
	                   .arg(art.width)
	                   .arg(art.height));
	return true;
}

void fzn_sticker_editor_view::remove_selected_rendition()
{
	fzn_sticker_entry_t *e = selected_entry();
	const int row = m_renditions->currentRow();

	if (!e || row < 0 || (size_t)row >= e->rendition_count)
		return;
	for (size_t i = (size_t)row + 1; i < e->rendition_count; i++)
		e->renditions[i - 1] = e->renditions[i];
	e->rendition_count--;
	memset(&e->renditions[e->rendition_count], 0, sizeof e->renditions[0]);
	rebuild_rendition_list();
	refresh_text_canvas();
}

bool fzn_sticker_editor_view::set_audio(const QString &file, QString *error_out)
{
	fzn_sticker_entry_t *e = selected_entry();
	const QFileInfo info(file);

	if (!e) {
		if (error_out)
			*error_out = tr("no sticker is selected");
		return false;
	}
	if (!is_nameable_file(info)) {
		if (error_out)
			*error_out = tr("that is not a file this pack can name (%1)").arg(file);
		return false;
	}
	if (m_folder.isEmpty())
		set_pack_folder(info.absolutePath());
	const QString relative = QDir(m_folder).relativeFilePath(info.absoluteFilePath());
	if (relative.startsWith(QStringLiteral("../")) || QDir::isAbsolutePath(relative)) {
		if (error_out)
			*error_out = tr("that file is outside the pack folder (%1)").arg(m_folder);
		return false;
	}
	if (!set_bounded(e->audio_path, &e->audio_path_len, FZN_STICKER_PATH_MAX, relative.toUtf8())) {
		if (error_out)
			*error_out = tr("that path is too long for a pack");
		return false;
	}
	/* A SOUND CHOSEN TURNS THE FLAG ON: the format refuses SOUND with no
	 * file, and a file with no flag is carried and never played. */
	e->flags |= FZN_STICKER_FLAG_SOUND;
	m_flag_sound->setChecked(true);
	m_audio->setText(relative);
	return true;
}

/* The spec's text for `m`, or empty with the format's reason in `why`. */
static QByteArray spec_text(const fzn_sticker_manifest_t *m, QString *why)
{
	size_t need = 0, wrote = 0;
	char err[160] = { 0 };

	if (!fzn_sticker_spec_format(m, nullptr, 0, &need, err, sizeof err)) {
		*why = QString::fromUtf8(err);
		return QByteArray();
	}
	QByteArray text((int)need, '\0');
	if (!fzn_sticker_spec_format(m, text.data(), (size_t)text.size(), &wrote, err, sizeof err)) {
		*why = QString::fromUtf8(err);
		return QByteArray();
	}
	text.truncate((int)wrote);
	return text;
}

bool fzn_sticker_editor_view::save_spec(const QString &path, QString *error_out)
{
	QString why;

	commit_widgets_into_selected();
	const QByteArray text = spec_text(&m_manifest, &why);
	if (text.isEmpty()) {
		if (error_out)
			*error_out = why;
		return false;
	}
	QFile f(path);
	if (!fzn_open_picked(f, QIODevice::WriteOnly | QIODevice::Truncate) || f.write(text) != text.size()) {
		if (error_out)
			*error_out = tr("could not write %1").arg(shown_path(path));
		return false;
	}
	f.close();
	m_spec_path = path;
	if (m_folder.isEmpty() && !path.startsWith(QLatin1String("content:")))
		set_pack_folder(QFileInfo(path).absolutePath());
	set_status(tr("Saved %1. Build pack makes and keeps the pack from it.").arg(shown_path(path)));
	return true;
}

bool fzn_sticker_editor_view::stage_pack(QString *path_out, QString *error_out)
{
	auto fail = [&](const QString &why) {
		if (error_out)
			*error_out = why;
		return false;
	};
	if (m_entries.empty())
		return fail(tr("add a sticker first"));
	if (m_folder.isEmpty())
		return fail(tr("choose the pack folder first: the art is read from it"));
	commit_widgets_into_selected();
	/* A copy, so staging touches nothing typed. */
	std::vector<fzn_sticker_entry_t> entries = m_entries;
	fzn_sticker_manifest_t m;
	fzn_rpc_sticker_manifest_init(&m, entries.data(), entries.size());
	memcpy(m.name, m_manifest.name, sizeof m.name);
	m.name_len = m_manifest.name_len;
	m.line_package = m_manifest.line_package;
	m.count = entries.size();

	/* Every file the stickers name, read once from the pack folder. */
	QList<QByteArray> names, blobs;
	size_t art_used = 0;
	auto take = [&](const char *p, size_t n) {
		const QByteArray name(p, (int)n);
		if (name.isEmpty() || names.contains(name))
			return true;
		QFile f(QDir(m_folder).filePath(QString::fromUtf8(name)));
		if (!f.open(QIODevice::ReadOnly))
			return false;
		const QByteArray bytes = f.readAll();
		art_used += (size_t)bytes.size();
		names.append(name);
		blobs.append(bytes);
		return true;
	};
	for (const fzn_sticker_entry_t &e : entries) {
		for (size_t r = 0; r < e.rendition_count; r++)
			if (!take(e.renditions[r].path, e.renditions[r].path_len))
				return fail(tr("could not read %1 in the pack folder")
				                    .arg(QString::fromUtf8(e.renditions[r].path, (int)e.renditions[r].path_len)));
		if (!take(e.audio_path, e.audio_path_len))
			return fail(tr("could not read %1 in the pack folder")
			                    .arg(QString::fromUtf8(e.audio_path, (int)e.audio_path_len)));
	}
	if (art_used > FZN_STICKER_PACK_MAX_LEN)
		return fail(tr("the art is larger than a pack can carry (%1 MiB)").arg(FZN_STICKER_PACK_MAX_LEN >> 20));
	/* WHICH TWO CLASH, said better than the node's one refusal for a pack
	 * that will not build: the same number given twice, or the same art
	 * twice, byte for byte -- the node derives an id from the art. */
	auto art_of = [&](const fzn_sticker_entry_t &e) {
		QByteArray all;
		for (size_t r = 0; r < e.rendition_count; r++) {
			const int at = names.indexOf(QByteArray(e.renditions[r].path, (int)e.renditions[r].path_len));
			all += QByteArray::number((qulonglong)r) + ':' + (at >= 0 ? blobs[at] : QByteArray());
		}
		const int sound = names.indexOf(QByteArray(e.audio_path, (int)e.audio_path_len));
		if (sound >= 0)
			all += "sound:" + blobs[sound];
		return all;
	};
	for (size_t i = 0; i < m.count; i++)
		for (size_t j = i + 1; j < m.count; j++)
			if ((m.entries[i].id && m.entries[i].id == m.entries[j].id)
			    || (!m.entries[i].id && !m.entries[j].id && art_of(m.entries[i]) == art_of(m.entries[j])))
				return fail(tr("stickers %1 and %2 have the same id -- the same art twice, or the same "
				               "number given twice")
				                    .arg(i + 1)
				                    .arg(j + 1));

	/* THE SPEC AND ITS ART STAGED where the node reads them, held until the
	 * next build. */
	const QString base = QStandardPaths::writableLocation(QStandardPaths::CacheLocation);
	QDir().mkpath(base);
	m_node_stage.reset(new QTemporaryDir(base + QStringLiteral("/pack-XXXXXX")));
	if (!m_node_stage->isValid())
		return fail(tr("could not stage the pack for the node"));
	QString why;
	const QByteArray text = spec_text(&m, &why);
	if (text.isEmpty())
		return fail(why);
	const QDir stage(m_node_stage->path());
	auto put = [&](const QString &rel, const QByteArray &bytes) {
		const QString at = stage.filePath(rel);
		if (!QDir().mkpath(QFileInfo(at).absolutePath()))
			return false;
		QFile f(at);
		return f.open(QIODevice::WriteOnly) && f.write(bytes) == bytes.size();
	};
	if (!put(QStringLiteral("pack.spec"), text))
		return fail(tr("could not stage the pack for the node"));
	for (int i = 0; i < names.size(); i++)
		if (!put(QString::fromUtf8(names[i]), blobs[i]))
			return fail(tr("could not stage %1 for the node").arg(QString::fromUtf8(names[i])));
	if (path_out)
		*path_out = stage.filePath(QStringLiteral("pack.spec"));
	return true;
}

bool fzn_sticker_editor_view::build_pack(QString *root_hex_out, QString *error_out)
{
	QString spec;
	uint8_t root[32];
	char hex[65];
	int host_only = 0;

	if (!stage_pack(&spec, error_out))
		return false;
	/* THE NODE BUILDS AND KEEPS IT, `put sticker SPEC` (sec 1278). */
	const QByteArray at = spec.toUtf8();
	if (fzn_rpc_sticker_put(&m_rpc->c, at.constData(), (size_t)at.size(), root, &host_only) != FZN_RPC_OK) {
		if (error_out)
			*error_out = QString::fromUtf8(fzn_gui_rpc_silent(m_rpc));
		return false;
	}
	fzn_hex_encode(root, 32, hex);
	const QString root_hex = QString::fromLatin1(hex, 64);
	if (root_hex_out)
		*root_hex_out = root_hex;
	set_status(host_only ? tr("Built and kept the pack of %1, on this host alone.")
	                          .arg(fzn_count_words(m_entries.size(), "sticker", "stickers"))
	                     : tr("Built and kept the pack of %1.").arg(fzn_count_words(m_entries.size(), "sticker", "stickers")));
	if (m_kept)
		m_kept(root_hex);
	return true;
}

QString fzn_sticker_editor_view::shown_path(const QString &path)
{
	if (!path.startsWith(QLatin1String("content:")))
		return path;
#ifdef Q_OS_ANDROID
	/* The document's display name, which Qt's content engine asks the
	 * provider for; decoded, since Qt may answer re-escaped. */
	const QString named = QUrl::fromPercentEncoding(QFileInfo(path).fileName().toUtf8());
	if (!named.isEmpty() && !named.startsWith(QLatin1String("content:")))
		return named;
#endif
	/* The text after the last separator once the escapes are undone. */
	const QString decoded = QUrl::fromPercentEncoding(path.toUtf8());
	const int cut = qMax(decoded.lastIndexOf(QLatin1Char('/')), decoded.lastIndexOf(QLatin1Char(':')));
	const QString last = decoded.mid(cut + 1);
	return last.isEmpty() ? path : last;
}

bool fzn_sticker_editor_view::open_spec(const QString &path, QString *error_out)
{
	QFile f(path);
	fzn_sticker_manifest_t parsed;
	char err[160] = { 0 };

	if (!fzn_open_picked(f, QIODevice::ReadOnly)) {
		if (error_out)
			*error_out = tr("could not read %1").arg(shown_path(path));
		return false;
	}
	const QByteArray text = f.read(FZN_RPC_STICKER_SPEC_MAX);
	if (fzn_rpc_sticker_spec_read(text.constData(), (size_t)text.size(), &parsed, err, sizeof err) != FZN_RPC_OK) {
		fzn_rpc_sticker_manifest_release(&parsed);
		/* The parser's reason names the LINE. */
		if (error_out)
			*error_out = QString::fromUtf8(err);
		return false;
	}
	m_entries.assign(parsed.entries, parsed.entries + parsed.count);
	m_manifest = parsed;
	m_manifest.entries = nullptr;
	fzn_rpc_sticker_manifest_release(&parsed);
	repoint();
	m_spec_path = path;
	/* THE FOLDER A SPEC SITS IN is what its art is relative to -- except a
	 * content:// document, which has none; one chosen before is kept. */
	if (!path.startsWith(QLatin1String("content:")))
		set_pack_folder(QFileInfo(path).absolutePath());
	m_loading = true;
	m_pack_name->setText(QString::fromUtf8(m_manifest.name, (int)m_manifest.name_len));
	m_loading = false;
	rebuild_sticker_list();
	m_stickers->setCurrentRow(m_manifest.count > 0 ? 0 : -1);
	load_selected_into_widgets();
	const QString opened = tr("Opened %1 -- %2").arg(shown_path(path), fzn_count_words(m_manifest.count, "sticker", "stickers"));
	set_status(m_folder.isEmpty() ? opened + tr(". Choose its Pack folder: the art is read from it.")
	           : path.startsWith(QLatin1String("content:"))
	                   ? opened + tr(". Its art is read from %1; choose its Pack folder if it is elsewhere.")
	                                      .arg(shown_path(m_folder))
	                   : opened);
	return true;
}
