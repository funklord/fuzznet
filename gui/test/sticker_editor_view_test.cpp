/*
 * sticker_editor_view_test -- authoring a sticker pack, fuzznet sec 1568,
 * against a scripted node: fuzzypickles' five editor tests, carried over
 * with the editor -- two stickers clashing named by their places; art read
 * by its bytes, not its name, and refused from outside the pack folder; a
 * message sticker's box drawn and dragged on its art, its fill and ink
 * picked from it, all reaching the spec; a kind's fields greyed where it
 * lacks them; the phone's arrangement moving the same widgets -- and the
 * node building and keeping the pack, the host told its root; and the
 * fields keeping the focus while typed into and across a turn.
 */
#include "../sticker_editor_view.h"
#include "shot.h"
#include "../phone_layout.h"
#include "../text_box_canvas.h"

#include <signal.h>
#include <sys/resource.h>

#include <QApplication>
#include <QCheckBox>
#include <QComboBox>
#include <QDir>
#include <QElapsedTimer>
#include <QFile>
#include <QImage>
#include <QKeyEvent>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QScrollArea>
#include <QMouseEvent>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QSpinBox>
#include <QTemporaryDir>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int checks, failures;

#define CHECK(cond, what)                                                                                \
	do {                                                                                             \
		checks++;                                                                                \
		if (!(cond)) {                                                                           \
			failures++;                                                                      \
			fprintf(stderr, "  FAIL sticker_editor_view_test.cpp:%d: %s\n", __LINE__, what); \
		}                                                                                        \
	} while (0)

#define ROOT "5757000000000000000000000000000000000000000000000000000000000009"

static char last_put[1024];
static int refuse_put;

static size_t node(void *ctx, const char *line, char *reply, size_t cap)
{
	(void)ctx;
	/* THE PACK BUILT AND KEPT (sec 1278): the staged spec named. */
	if (!strncmp(line, "put sticker ", 12)) {
		snprintf(last_put, sizeof last_put, "%s", line);
		return refuse_put ? (size_t)snprintf(reply, cap, "error that pack does not build\n")
		                  : (size_t)snprintf(reply, cap, "ok " ROOT "\n");
	}
	return (size_t)snprintf(reply, cap, "error no such thing\n");
}

static QString write_art(const QDir &dir, const QString &name, QSize size, const char *format)
{
	QImage img(size, QImage::Format_ARGB32);
	img.fill(Qt::green);
	const QString path = dir.filePath(name);
	img.save(path, format);
	return path;
}

/* TWO STICKERS CLASHING, named by their places: the same art twice, or the
 * same number given twice, which the spec's parser refuses as it reads. */
static void clashing_stickers_named()
{
	QTemporaryDir dir;
	QImage red(16, 16, QImage::Format_ARGB32), blue(16, 16, QImage::Format_ARGB32);

	red.fill(Qt::red);
	blue.fill(Qt::blue);
	red.save(dir.filePath(QStringLiteral("red.png")));
	red.save(dir.filePath(QStringLiteral("red-again.png")));
	blue.save(dir.filePath(QStringLiteral("blue.png")));
	auto stage = [&](const char *spec_text, QString *error) {
		QFile spec(dir.filePath(QStringLiteral("clash.spec")));
		if (!spec.open(QIODevice::WriteOnly | QIODevice::Truncate))
			return false;
		spec.write(spec_text);
		spec.close();
		fzn_sticker_editor_view ed(node, nullptr);
		if (!ed.open_spec(spec.fileName(), error))
			return false;
		QString path;
		return ed.stage_pack(&path, error);
	};
	QString why;
	CHECK(!stage("name c\nsticker static\nmain png 16 16 red.png\nsticker static\nmain png 16 16 red.png\n", &why)
	              && why.contains("stickers 1 and 2"),
	      "the same art named twice was not said as stickers 1 and 2");
	why.clear();
	CHECK(!stage("name c\nsticker static\nmain png 16 16 red.png\nsticker static\nmain png 16 16 red-again.png\n",
	             &why)
	              && why.contains("stickers 1 and 2"),
	      "the same art in two files was not said as stickers 1 and 2");
	why.clear();
	CHECK(!stage("name c\nsticker 7 static\nmain png 16 16 red.png\nsticker 7 static\nmain png 16 16 blue.png\n",
	             &why)
	              && why.contains("two stickers share one id"),
	      "one number given twice was not refused as the spec was read");
	why.clear();
	CHECK(stage("name c\nsticker static\nmain png 16 16 red.png\nsticker static\nmain png 16 16 blue.png\n",
	            &why),
	      "two stickers of distinct art were refused");
}

/* ART READ BY ITS BYTES: a PNG called .webp recorded as PNG; what is no
 * art refused with a reason; art from outside the pack folder refused,
 * naming the folder. */
static void art_read_by_its_bytes()
{
	QTemporaryDir tmp, elsewhere;
	const QDir dir(tmp.path());
	const QString lying = write_art(dir, QStringLiteral("actually_a_png.webp"), QSize(64, 32), "PNG");
	fzn_sticker_editor_view ed(node, nullptr);
	QString error;

	ed.set_pack_folder(dir.absolutePath());
	ed.add_sticker();
	CHECK(ed.add_rendition(FZN_STICKER_THUMB, lying, &error)
	              && ed.manifest().entries[0].renditions[0].format == FZN_STICKER_PNG
	              && ed.manifest().entries[0].renditions[0].width == 64,
	      "a PNG named .webp was not recorded as a 64 px PNG");
	const QString junk = dir.filePath(QStringLiteral("notes.txt"));
	{
		QFile f(junk);
		f.open(QIODevice::WriteOnly);
		f.write("this is not a picture\n");
	}
	error.clear();
	CHECK(!ed.add_rendition(FZN_STICKER_MAIN, junk, &error) && !error.isEmpty()
	              && ed.manifest().entries[0].rendition_count == 1,
	      "a file that is no art was recorded, or refused without a reason");
	const QString outside = write_art(QDir(elsewhere.path()), QStringLiteral("stray.png"), QSize(16, 16), "PNG");
	error.clear();
	CHECK(!ed.add_rendition(FZN_STICKER_MAIN, outside, &error) && error.contains(dir.absolutePath())
	              && ed.manifest().entries[0].rendition_count == 1,
	      "art from outside the pack folder was taken, or refused without naming the folder");
}

/* A MESSAGE STICKER'S BOX drawn on its art, its fill and ink taken from
 * it, its turn kept, all reaching the spec and read back. */
static void text_box_drawn_on_the_art()
{
	QTemporaryDir dir;
	QImage sign(64, 64, QImage::Format_ARGB32);

	sign.fill(QColor(150, 100, 60));
	for (int y = 20; y < 44; y++)
		for (int x = 8; x < 56; x++)
			sign.setPixelColor(x, y, QColor(255, 255, 255));
	const QString art = dir.filePath(QStringLiteral("sign.png"));
	sign.save(art);

	fzn_sticker_editor_view ed(node, nullptr);
	ed.set_pack_folder(dir.path());
	ed.add_sticker();
	auto *kind = ed.findChild<QComboBox *>(QStringLiteral("sticker_editor_kind"));
	auto *canvas = static_cast<fzn_text_box_canvas *>(ed.findChild<QWidget *>(QStringLiteral("sticker_editor_text_canvas")));
	auto *pick = ed.findChild<QPushButton *>(QStringLiteral("sticker_editor_text_pick"));
	auto *pick_ink = ed.findChild<QPushButton *>(QStringLiteral("sticker_editor_text_pick_ink"));
	auto *fill = ed.findChild<QLineEdit *>(QStringLiteral("sticker_editor_text_fill"));
	auto *ink = ed.findChild<QLineEdit *>(QStringLiteral("sticker_editor_text_ink"));
	auto *x = ed.findChild<QSpinBox *>(QStringLiteral("sticker_editor_text_x"));
	auto *w = ed.findChild<QSpinBox *>(QStringLiteral("sticker_editor_text_w"));
	auto *limit = ed.findChild<QSpinBox *>(QStringLiteral("sticker_editor_text_limit"));
	auto *angle = ed.findChild<QSpinBox *>(QStringLiteral("sticker_editor_text_angle"));
	CHECK(kind && canvas && pick && pick_ink && fill && ink && x && w && limit && angle, "fixture: the editor's parts");
	if (!(kind && canvas && pick && pick_ink && fill && ink && x && w && limit && angle))
		return;
	CHECK(!canvas->isVisibleTo(&ed), "a kind with no text box showed the canvas");
	for (int i = 0; i < kind->count(); i++)
		if (kind->itemData(i).toInt() == FZN_STICKER_MESSAGE)
			kind->setCurrentIndex(i);
	QString error;
	CHECK(canvas->isVisibleTo(&ed) && ed.add_rendition(FZN_STICKER_MAIN, art, &error)
	              && canvas->art().size() == QSize(64, 64),
	      "a message sticker's canvas did not show its main art");
	limit->setValue(12);

	/* SHOWN AT TWICE THE ART'S SIZE, so a drag in the widget's pixels has
	 * to come out in the art's. */
	canvas->resize(128, 128);
	auto mouse = [&](QEvent::Type type, QPoint at_art) {
		const QPoint at = canvas->from_art(at_art);
		QMouseEvent ev(type, QPointF(at), QPointF(canvas->mapToGlobal(at)), Qt::LeftButton,
		               type == QEvent::MouseButtonRelease ? Qt::NoButton : Qt::LeftButton, Qt::NoModifier);
		QApplication::sendEvent(canvas, &ev);
	};
	mouse(QEvent::MouseButtonPress, QPoint(56, 44));
	mouse(QEvent::MouseMove, QPoint(30, 30));
	mouse(QEvent::MouseButtonRelease, QPoint(8, 20));
	const fzn_sticker_entry_t &e = ed.manifest().entries[0];
	CHECK(e.text_x == 8 && e.text_y == 20 && e.text_w == 48 && e.text_h == 24 && x->value() == 8 && w->value() == 48,
	      "a box dragged on the art did not land in the art's pixels and the fields");
	x->setValue(10);
	CHECK(canvas->box() == QRect(10, 20, 48, 24), "a number typed did not move the box drawn");

	/* A CLICK WHILE PICKING takes the panel's white, and starts no box. */
	pick->setChecked(true);
	mouse(QEvent::MouseButtonPress, QPoint(30, 30));
	mouse(QEvent::MouseButtonRelease, QPoint(30, 30));
	CHECK(fill->text() == "FFFFFFFF" && e.text_fill == 0xFFFFFFFFu && !pick->isChecked()
	              && canvas->box() == QRect(10, 20, 48, 24),
	      "a fill was not picked from the art, or the pick drew a box");
	fill->setText(QStringLiteral("FF00"));
	CHECK(e.text_fill == 0xFFFFFFFFu, "half a fill typed replaced the last whole one");
	fill->setText(QStringLiteral("FFFFFFFF"));
	/* THE INK the same way, into its own field; its button lets the fill's go. */
	pick->setChecked(true);
	pick_ink->setChecked(true);
	const bool let_go = !pick->isChecked();
	mouse(QEvent::MouseButtonPress, QPoint(2, 2));
	mouse(QEvent::MouseButtonRelease, QPoint(2, 2));
	CHECK(let_go && ink->text() == "96643CFF" && e.text_ink == 0x96643CFFu && e.text_fill == 0xFFFFFFFFu
	              && !pick_ink->isChecked(),
	      "the ink was not picked into its own field, or the fill's pick was kept");
	angle->setValue(15);
	CHECK(e.text_turn == 15, "the box's turn was not kept");

	const QString spec = dir.filePath(QStringLiteral("pack.spec"));
	CHECK(ed.save_spec(spec, &error), "the spec was not saved");
	QFile f(spec);
	f.open(QIODevice::ReadOnly);
	CHECK(QString::fromUtf8(f.readAll()).contains("text 12 10 20 48 24 FFFFFFFF 96643CFF 15\n"),
	      "the text box, fill, ink and turn did not reach the spec");
	f.close();

	/* A DISK THAT FILLS, sec 2461: the spec kept before is there yet. */
	{
		struct rlimit had, few;
		f.open(QIODevice::ReadOnly);
		const QByteArray before = f.readAll();
		f.close();
		getrlimit(RLIMIT_FSIZE, &had);
		few = had;
		few.rlim_cur = 8;
		signal(SIGXFSZ, SIG_IGN);
		setrlimit(RLIMIT_FSIZE, &few);
		const bool saved = ed.save_spec(spec, &error);
		setrlimit(RLIMIT_FSIZE, &had);
		f.open(QIODevice::ReadOnly);
		CHECK(!saved && before.size() > 8 && f.readAll() == before, "a spec that could not be written was said saved, or took the one before with it");
		f.close();
	}

	fzn_sticker_editor_view again(node, nullptr);
	auto *fill2 = again.findChild<QLineEdit *>(QStringLiteral("sticker_editor_text_fill"));
	auto *ink2 = again.findChild<QLineEdit *>(QStringLiteral("sticker_editor_text_ink"));
	auto *angle2 = again.findChild<QSpinBox *>(QStringLiteral("sticker_editor_text_angle"));
	auto *canvas2 = static_cast<fzn_text_box_canvas *>(again.findChild<QWidget *>(QStringLiteral("sticker_editor_text_canvas")));
	CHECK(again.open_spec(spec, &error) && fill2->text() == "FFFFFFFF" && ink2->text() == "96643CFF"
	              && angle2->value() == 15 && canvas2->box() == QRect(10, 20, 48, 24)
	              && canvas2->art().size() == QSize(64, 64),
	      "the box, fill, ink, turn and art did not come back with the spec");
	fzn_test_shot(&ed, "sticker_editor_view");
}

/* A KIND'S FIELDS GREYED where it lacks them, from the format's own table,
 * kind by kind. */
static void fields_a_kind_lacks_greyed()
{
	fzn_sticker_editor_view ed(node, nullptr);

	ed.add_sticker();
	auto *kind = ed.findChild<QComboBox *>(QStringLiteral("sticker_editor_kind"));
	auto *limit = ed.findChild<QSpinBox *>(QStringLiteral("sticker_editor_text_limit"));
	auto *big = ed.findChild<QCheckBox *>(QStringLiteral("sticker_editor_flag_big"));
	auto *animated = ed.findChild<QCheckBox *>(QStringLiteral("sticker_editor_flag_animated"));
	auto *sound = ed.findChild<QCheckBox *>(QStringLiteral("sticker_editor_flag_sound"));
	auto *audio = ed.findChild<QPushButton *>(QStringLiteral("sticker_editor_audio"));
	CHECK(kind && limit && big && animated && sound && audio, "fixture: the editor's fields");
	if (!(kind && limit && big && animated && sound && audio))
		return;
	auto choose = [&](int type) {
		for (int i = 0; i < kind->count(); i++)
			if (kind->itemData(i).toInt() == type)
				kind->setCurrentIndex(i);
	};
	choose(FZN_STICKER_STATIC);
	const bool static_box = limit->isEnabled();
	choose(FZN_STICKER_MESSAGE);
	const bool message_box = limit->isEnabled();
	choose(FZN_STICKER_NAMED);
	CHECK(!static_box && message_box && limit->isEnabled(),
	      "a text box was offered to a static sticker, or not to a message or name sticker");
	choose(FZN_STICKER_ANIMATED);
	const bool animated_animated = animated->isEnabled();
	choose(FZN_STICKER_POPUP);
	CHECK(!animated_animated && animated->isEnabled(), "\"also animated\" was offered to an animated sticker");
	choose(FZN_STICKER_EMOJI);
	const bool emoji_big = big->isEnabled();
	choose(FZN_STICKER_STATIC);
	CHECK(!emoji_big && big->isEnabled(), "\"big\" was offered to an emoji");
	const bool audio_before = audio->isEnabled();
	sound->setChecked(true);
	CHECK(!audio_before && audio->isEnabled(), "the sound file did not follow the sound flag");
}

/* THE PHONE'S ARRANGEMENT moves the same widgets: on the pack first, a
 * sticker opened by a click with its title saying which and following its
 * description, back again, a selection alone not drilling in, and nothing
 * typed lost on the way round. */
static void phone_layout_moves_the_same_widgets()
{
	fzn_sticker_editor_view ed(node, nullptr);
	auto *desc = ed.findChild<QLineEdit *>(QStringLiteral("sticker_editor_description"));
	auto *list = ed.findChild<QListWidget *>(QStringLiteral("sticker_editor_list"));
	auto *back = ed.findChild<QPushButton *>(QStringLiteral("sticker_editor_back"));
	auto *title = ed.findChild<QLabel *>(QStringLiteral("sticker_editor_detail_title"));

	CHECK(desc && list && back && title, "fixture: the editor's parts");
	if (!(desc && list && back && title))
		return;
	ed.add_sticker();
	desc->setText(QStringLiteral("a ginger cat waving hello"));
	ed.add_sticker();
	desc->setText(QStringLiteral("the same cat spinning very fast"));
	CHECK(list->count() == 2 && ed.current_layout() == fzn_sticker_editor_view::layout_mode::desktop
	              && !ed.showing_detail(),
	      "a desktop's editor did not hold two stickers side by side");
	/* A PHONE'S WIDTH, sec 1271's line, as a resize sets it. */
	ed.show();
	ed.resize(400, 700);
	QApplication::processEvents();
	CHECK(ed.current_layout() == fzn_sticker_editor_view::layout_mode::mobile && !ed.showing_detail(),
	      "a phone's width did not arrange the editor for a phone, on the pack");
	CHECK(ed.minimumSizeHint().width() <= 320, "a phone's editor is wider than a 320 px screen");
	/* A STICKER'S OWN FIELDS at a finger's size, as a phone has them, with nothing to
	 * scroll for sideways: a number's minus and plus are 48 px each (sec 2187). */
	{
		const fzn_test_touch touch;
		fzn_sticker_editor_view finger(node, nullptr);
		finger.add_sticker();
		finger.show();
		finger.resize(320, 700);
		QApplication::processEvents();
		auto *rows = finger.findChild<QListWidget *>(QStringLiteral("sticker_editor_list"));
		rows->setCurrentRow(0);
		rows->itemClicked(rows->item(0));
		QApplication::processEvents();
		auto *page = finger.findChild<QScrollArea *>(QStringLiteral("sticker_editor_detail_scroll"));
		CHECK(page && page->isVisible() && page->widget()->minimumSizeHint().width() <= page->viewport()->width(),
		      "at a finger's size a sticker's fields are wider than a 320 px screen");
	}
	list->setCurrentRow(0);
	list->itemClicked(list->item(0));
	CHECK(ed.showing_detail() && title->text().contains("ginger cat")
	              && ed.findChild<QLineEdit *>(QStringLiteral("sticker_editor_description")) == desc
	              && desc->text() == "a ginger cat waving hello",
	      "a sticker clicked on a phone did not open with its title and its own fields");
	desc->setText(QStringLiteral("a ginger cat waving both paws"));
	CHECK(title->text().contains("both paws"), "the title did not follow the description");
	back->click();
	const bool back_on_pack = !ed.showing_detail();
	list->setCurrentRow(1);
	CHECK(back_on_pack && !ed.showing_detail(), "Back did not return to the pack, or a selection drilled in");
	/* BY RETURN TOO, sec 2450: nothing but a click or a screen reader's tap opened one. */
	{
		QKeyEvent enter(QEvent::KeyPress, Qt::Key_Return, Qt::NoModifier);

		QApplication::sendEvent(list, &enter);
		CHECK(ed.showing_detail(), "Return on a sticker opened nothing in a narrow window");
		back->click();
	}
	ed.resize(900, 700);
	QApplication::processEvents();
	list->setCurrentRow(0);
	CHECK(ed.current_layout() == fzn_sticker_editor_view::layout_mode::desktop && !ed.showing_detail()
	              && ed.findChild<QListWidget *>(QStringLiteral("sticker_editor_list")) == list
	              && ed.manifest().count == 2 && desc->text() == "a ginger cat waving both paws",
	      "the way back to a desktop lost a widget or something typed");
	CHECK(ed.minimumSizeHint().width() <= 900, "the editor is wider than a desktop's window");
	ed.hide();
}

/* Events handled until `done`, or five seconds. */
template <class F> static bool until(F done)
{
	QElapsedTimer t;

	for (t.start(); !done() && t.elapsed() < 5000;)
		QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
	return done();
}

/* Each character pressed into whichever widget has the focus, as a keyboard
 * -- the one on the screen or a physical one -- delivers it. */
static void type_into_focus(const QString &text)
{
	for (const QChar c : text) {
		QWidget *to = QApplication::focusWidget();
		if (!to)
			return;
		QKeyEvent press(QEvent::KeyPress, 0, Qt::NoModifier, QString(c));
		QKeyEvent release(QEvent::KeyRelease, 0, Qt::NoModifier, QString(c));
		QApplication::sendEvent(to, &press);
		QApplication::sendEvent(to, &release);
	}
}

/* TYPED INTO, THE FIELDS KEEP THE FOCUS: each character rebuilds the list,
 * which once loaded no sticker and disabled the field typed in ("abc" gave
 * "a", softkeys' session 2026-12-24); a turn, which moves every widget, keeps
 * it too, a phone showing the sticker's page it is on; and the id says it
 * takes digits, so a keyboard on the screen opens on them. */
static void typing_keeps_the_focus()
{
	fzn_sticker_editor_view ed(node, nullptr);
	auto *desc = ed.findChild<QLineEdit *>(QStringLiteral("sticker_editor_description"));
	auto *words = ed.findChild<QPlainTextEdit *>(QStringLiteral("sticker_editor_keywords"));
	auto *id = ed.findChild<QLineEdit *>(QStringLiteral("sticker_editor_id"));

	CHECK(desc && words && id, "fixture: the editor's fields");
	if (!(desc && words && id))
		return;
	CHECK(id->inputMethodHints() & Qt::ImhDigitsOnly, "the id did not say it takes digits only");
	ed.resize(900, 700);
	ed.show();
	ed.activateWindow();
	CHECK(until([&]() { return ed.isActiveWindow(); }), "fixture: the editor is the active window");
	ed.add_sticker();
	desc->setFocus();
	CHECK(until([&]() { return desc->hasFocus(); }), "fixture: the description has the focus");
	type_into_focus(QStringLiteral("abc"));
	CHECK(desc->text() == "abc" && desc->hasFocus() && desc->isEnabled(),
	      "typing in the description lost the focus after a character");
	words->setFocus();
	CHECK(until([&]() { return words->hasFocus(); }), "fixture: the keywords have the focus");
	type_into_focus(QStringLiteral("cat"));
	CHECK(words->toPlainText() == "cat" && words->hasFocus(), "typing in the keywords lost the focus");
	desc->setFocus();
	CHECK(until([&]() { return desc->hasFocus(); }), "fixture: the description has the focus again");
	ed.resize(400, 700);
	QApplication::processEvents();
	CHECK(ed.current_layout() == fzn_sticker_editor_view::layout_mode::mobile && ed.showing_detail()
	              && desc->hasFocus(),
	      "turned to a phone, the description lost the focus or its page");
	type_into_focus(QStringLiteral("d"));
	ed.resize(900, 700);
	QApplication::processEvents();
	CHECK(ed.current_layout() == fzn_sticker_editor_view::layout_mode::desktop && desc->hasFocus()
	              && desc->text() == "abcd",
	      "turned back to a desktop, the description lost the focus or what was typed");
	ed.hide();
}

/* THE NODE BUILDS AND KEEPS THE PACK (`put sticker SPEC`), the host told
 * its root and the log the outcome; a refusal said. */
static void node_builds_and_keeps()
{
	QTemporaryDir dir;
	const QString art = write_art(QDir(dir.path()), QStringLiteral("cat.png"), QSize(32, 32), "PNG");
	fzn_sticker_editor_view ed(node, nullptr);
	QString kept, root, error;
	QStringList logged;

	ed.on_pack_kept([&kept](const QString &r) { kept = r; });
	ed.on_log([&logged](const QString &line) { logged << line; });
	CHECK(!ed.build_pack(&root, &error) && error.contains("add a sticker first") && !last_put[0],
	      "an empty pack was asked of the node");
	ed.add_sticker();
	CHECK(ed.add_rendition(FZN_STICKER_MAIN, art, &error), "fixture: a sticker's art");
	CHECK(ed.build_pack(&root, &error) && !strncmp(last_put, "put sticker ", 12) && strstr(last_put, "pack.spec")
	              && root == ROOT && kept == ROOT && logged.last().startsWith("Built and kept the pack of 1 sticker"),
	      "the pack was not built and kept by the node, the host told its root");
	refuse_put = 1;
	error.clear();
	CHECK(!ed.build_pack(&root, &error) && error.contains("does not build"), "the node's refusal was not said");
	refuse_put = 0;
}

int main(int argc, char **argv)
{
	qputenv("QT_QPA_PLATFORM", "offscreen");
	QApplication app(argc, argv);

	clashing_stickers_named();
	art_read_by_its_bytes();
	text_box_drawn_on_the_art();
	fields_a_kind_lacks_greyed();
	phone_layout_moves_the_same_widgets();
	typing_keeps_the_focus();
	node_builds_and_keeps();
	CHECK(0, "deliberate");
	failures--;
	if (failures) {
		fprintf(stderr, "gui sticker_editor_view_test: %d of %d checks failed\n", failures, checks);
		return 1;
	}
	printf("gui sticker_editor_view_test: all %d checks passed\n", checks);
	return 0;
}
