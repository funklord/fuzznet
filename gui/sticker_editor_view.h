/*
 * Authoring a sticker pack, as a widget: fuzznet sec 1568, moved here from
 * fuzzypickles' sticker_editor -- building packs is a feature any consumer
 * could want, so it is fuzznet's (sec 1070), and its author handed it over.
 *
 * A GENERAL EDITOR, NOT AN IMPORT WIZARD. Converting a LINE archive is one
 * way to fill this in, but the thing edited is a pack, and authoring one
 * from nothing is the case that has to work.
 *
 * THE NODE BUILDS AND KEEPS THE PACK (`put sticker SPEC`, sec 1278): Build
 * writes the spec -- ids derived from the art by the node -- and the art it
 * names into a staging directory the node can read, and asks the node to
 * keep it; the host is told the root (`on_pack_kept`). Save writes the spec
 * alone, the diffable, reproducible text kept beside the art.
 *
 * ART COMES FROM A FILE PICKER, ONE RENDITION AT A TIME, its format and size
 * read from the bytes (fzn_sticker_inspect_art), never from the name: a
 * sticker is a set of renditions with distinct roles, and matching a folder
 * by name is guessing which file is the thumbnail.
 *
 * THE PACK FOLDER IS PART OF THE MODEL. A spec's rendition paths are
 * relative to it and are also the paths inside the built pack, so art from
 * outside it is refused, saying so. The first file picked sets the folder
 * when none is set.
 *
 * WHAT IS GREYED OUT COMES FROM THE FORMAT: fzn_sticker_field_applies is
 * the one table of which fields a kind has, shared with the validator and
 * the importer.
 *
 * TWO ARRANGEMENTS OF ONE SET OF WIDGETS: a desktop's pack beside the
 * sticker chosen, and a phone's pack as the screen with a sticker opened
 * over it and a way back. At sec 1271's line, or as the host pins it.
 *
 * The public methods are what the buttons call, taking their arguments
 * rather than opening dialogs, so a suite drives the whole editor without
 * a file chooser it cannot click. NO Q_OBJECT AND THEREFORE NO moc.
 */
#ifndef FZN_GUI_STICKER_EDITOR_VIEW_H
#define FZN_GUI_STICKER_EDITOR_VIEW_H

#include "notebook_view.h"

#include <QString>
#include <QWidget>

#include <functional>
#include <memory>
#include <vector>

extern "C" {
#include "../sticker/pack.h"
}

class QCheckBox;
class QComboBox;
class QFormLayout;
class QGridLayout;
class QLabel;
class QLineEdit;
class QListWidget;
class QPlainTextEdit;
class QPushButton;
class QScrollArea;
class QSpinBox;
class QSplitter;
class QStackedWidget;
class QTemporaryDir;
class fzn_text_box_canvas;
struct fzn_gui_rpc;

class fzn_sticker_editor_view : public QWidget {
public:
	enum class layout_mode { desktop, mobile };

	fzn_sticker_editor_view(fzn_notebook_view_ask_t ask, void *ask_ctx, QWidget *parent = nullptr);
	~fzn_sticker_editor_view() override;

	/* The arrangement; a resize sets it from fzn_phone_layout. */
	void set_layout_mode(layout_mode m);
	layout_mode current_layout() const { return m_layout; }
	/* Which phone page is up; always false on a desktop's. */
	bool showing_detail() const;

	/* The pack as it stands. */
	const fzn_sticker_manifest_t &manifest() const { return m_manifest; }

	/* Where the spec is saved, and what rendition paths are relative to.
	 * Empty until a file is picked or a spec is opened. */
	QString pack_folder() const { return m_folder; }
	void set_pack_folder(const QString &dir);

	/* The line under the editor: what just happened, or why it did not. */
	QString status() const;
	/* EACH ACT'S OUTCOME told to the host, a line at a time, as the other
	 * views tell theirs (sec 1553). */
	void on_log(std::function<void(const QString &line)> log) { m_log = std::move(log); }
	/* A PACK BUILT AND KEPT by the node, its root in 64 hex digits: a host
	 * shows it in its picker (fzn_sticker_picker_view::show_pack). */
	void on_pack_kept(std::function<void(const QString &root_hex)> kept) { m_kept = std::move(kept); }

	/* Adds a sticker and selects it; its id is the node's to derive. */
	void add_sticker();
	void remove_selected_sticker();

	/* Records `file` as the chosen sticker's rendition for `role`, its
	 * format and size read from the file. False, with `error_out`, for a
	 * file that is not art a pack can carry, is outside the pack folder, or
	 * names a path too long. One rendition per role: a second thumbnail
	 * REPLACES the first, since a sticker with two has one that never draws. */
	bool add_rendition(uint8_t role, const QString &file, QString *error_out);
	void remove_selected_rendition();
	bool set_audio(const QString &file, QString *error_out);

	/* The spec written, or false with the format's reason, which names the
	 * sticker; and a spec read back, its parser's reason naming the line. */
	bool save_spec(const QString &path, QString *error_out);
	bool open_spec(const QString &path, QString *error_out);

	/* THE SPEC AND ITS ART STAGED where the node reads them, its path in
	 * `path_out`; false with a reason -- among them two stickers that would
	 * clash, the same number given twice or the same art twice, named by
	 * their places rather than left to the node's one refusal. */
	bool stage_pack(QString *path_out, QString *error_out);
	/* Staged and kept by the node (`put sticker SPEC`): the root in
	 * `root_hex_out`, the host told. */
	bool build_pack(QString *root_hex_out, QString *error_out);

	/* A path as a person reads it: a content:// URI by its last name. */
	static QString shown_path(const QString &path);

protected:
	void resizeEvent(class QResizeEvent *event) override;

private:
	void apply_layout();
	void arrange_layout(bool detail_had_focus);
	void show_mode_page(QWidget *shown, QWidget *hidden);
	void arrange_pack_row();
	void arrange_bottom_row();
	void arrange_text_row();
	void arrange_art_buttons();
	void show_pack_page();
	void show_detail_page();
	void rebuild_sticker_list();
	void load_selected_into_widgets();
	void commit_widgets_into_selected();
	void apply_field_rules();
	void rebuild_rendition_list();
	void refresh_text_canvas();
	void fields_edited();
	void kind_changed();
	void box_drawn(const QRect &box);
	void colour_picked(const class QColor &colour);
	void set_status(const QString &text, bool is_error = false);
	fzn_sticker_entry_t *selected_entry();
	const fzn_sticker_entry_t *selected_entry() const;
	void repoint();

	struct fzn_gui_rpc *m_rpc;
	std::function<void(const QString &line)> m_log;
	std::function<void(const QString &root_hex)> m_kept;
	/* The staged spec and art, held until the next build so the node has
	 * read them by then; removed with the editor. */
	std::unique_ptr<QTemporaryDir> m_node_stage;

	/* The manifest points into m_entries; repoint() after a size change. */
	std::vector<fzn_sticker_entry_t> m_entries;
	fzn_sticker_manifest_t m_manifest{};
	QString m_folder;
	QString m_spec_path;
	/* Set while widgets are filled from the model, so their change signals
	 * do not write the half-loaded state back. */
	bool m_loading = false;
	layout_mode m_layout = layout_mode::desktop;

	/* The four movable groups: an arrangement moves these, never builds a
	 * second set, which would be two behaviours to keep in step. */
	QWidget *m_pack_box = nullptr;
	QWidget *m_list_side = nullptr;
	QWidget *m_detail = nullptr;
	QWidget *m_bottom_box = nullptr;

	QStackedWidget *m_modes = nullptr; /* desktop page | phone nav */
	QWidget *m_desktop_page = nullptr;
	QScrollArea *m_desktop_scroll = nullptr;
	QSplitter *m_split = nullptr;
	QStackedWidget *m_mobile_nav = nullptr; /* pack page | detail page */
	QWidget *m_mobile_pack_page = nullptr;
	QWidget *m_mobile_detail_page = nullptr;
	QLabel *m_detail_title = nullptr;
	QScrollArea *m_detail_scroll = nullptr;
	QFormLayout *m_form = nullptr;

	QGridLayout *m_pack_grid = nullptr;
	QGridLayout *m_bottom_grid = nullptr;
	QGridLayout *m_text_grid = nullptr;
	QGridLayout *m_art_button_grid = nullptr;
	QLabel *m_text_label = nullptr;
	QPushButton *m_add_rendition_button = nullptr;
	QPushButton *m_drop_rendition_button = nullptr;
	QLabel *m_pack_label = nullptr;
	QPushButton *m_folder_button = nullptr;
	QPushButton *m_open_button = nullptr;
	QPushButton *m_save_button = nullptr;
	QPushButton *m_build_button = nullptr;

	QLineEdit *m_pack_name = nullptr;
	QLabel *m_folder_label = nullptr;
	QListWidget *m_stickers = nullptr;
	QLineEdit *m_id = nullptr; /* empty: derived from the art */
	QComboBox *m_kind = nullptr;
	QCheckBox *m_flag_sound = nullptr;
	QCheckBox *m_flag_big = nullptr;
	QCheckBox *m_flag_animated = nullptr;
	QLineEdit *m_description = nullptr;
	QPlainTextEdit *m_keywords = nullptr;
	QListWidget *m_renditions = nullptr;
	QComboBox *m_role = nullptr;
	QLabel *m_audio = nullptr;
	QPushButton *m_audio_button = nullptr;
	QSpinBox *m_text_limit = nullptr;
	QSpinBox *m_text_x = nullptr;
	QSpinBox *m_text_y = nullptr;
	QSpinBox *m_text_w = nullptr;
	QSpinBox *m_text_h = nullptr;
	/* The box drawn on the art, its fill and ink as RRGGBBAA (empty for
	 * none, or the client's), each picked from the art, its turn, and words
	 * to try -- the editor's only, never kept in the pack. */
	fzn_text_box_canvas *m_text_canvas = nullptr;
	QLineEdit *m_text_fill = nullptr;
	QPushButton *m_text_pick = nullptr;
	QLineEdit *m_text_ink = nullptr;
	QPushButton *m_text_pick_ink = nullptr;
	QSpinBox *m_text_angle = nullptr;
	QLineEdit *m_text_try = nullptr;
	QString m_canvas_art_path; /* what the canvas holds, so typing does not reload it */
	QLabel *m_status = nullptr;
};

#endif /* FZN_GUI_STICKER_EDITOR_VIEW_H */
