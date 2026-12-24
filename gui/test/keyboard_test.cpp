/*
 * A VIEW TYPED INTO WITH THE KEYBOARD ON THE SCREEN (softkeys), in a window as a
 * host makes one: the view in a scroll area and the keyboard under it.
 */
#include "../config_view.h"

#include "softkeys/form_keyboard.h"
#include "softkeys/key_cap.h"

#include <QApplication>
#include <QElapsedTimer>
#include <QLineEdit>
#include <QScrollArea>
#include <QVBoxLayout>

#include <cstdio>

static int checks, failures;
#define CHECK(cond, why)                                                                                               \
	do {                                                                                                           \
		checks++;                                                                                              \
		if (!(cond)) {                                                                                         \
			failures++;                                                                                    \
			fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, why);                                       \
		}                                                                                                      \
	} while (0)

/* Events handled until `done`, or five seconds. */
template <class F> static bool until(F done)
{
	QElapsedTimer t;

	for (t.start(); !done() && t.elapsed() < 5000;)
		QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
	return done();
}

static bool press(sk_form_keyboard *keys, const QString &label)
{
	const QList<sk_key_cap *> caps = keys->findChildren<sk_key_cap *>();

	for (sk_key_cap *cap : caps)
		if (cap->isVisible() && cap->text() == label) {
			cap->click();
			return true;
		}
	return false;
}

int main(int argc, char **argv)
{
	qputenv("QT_QPA_PLATFORM", "offscreen");
	QApplication app(argc, argv);

	sk_form_keyboard::set_in_use(true);

	QWidget window;
	auto *col = new QVBoxLayout(&window);
	auto *area = new QScrollArea(&window);
	auto *view = new fzn_config_view(nullptr);

	area->setWidget(view);
	area->setWidgetResizable(true);
	col->setContentsMargins(0, 0, 0, 0);
	col->addWidget(area, 1);
	auto *keys = new sk_form_keyboard(&window);
	col->addWidget(keys);
	window.resize(400, 700);
	window.show();
	window.activateWindow();
	CHECK(until([&]() { return window.isActiveWindow(); }), "fixture: the window is the active one");

	const QList<QLineEdit *> fields = view->findChildren<QLineEdit *>();
	CHECK(fields.size() >= 2, "fixture: a view with fields");
	if (fields.size() < 2)
		return 1;
	fields[0]->setFocus();
	CHECK(until([&]() { return keys->isVisible(); }), "a field with the focus brought no keyboard");
	CHECK(press(keys, "a") && press(keys, "b") && fields[0]->text() == "ab", "what was pressed was not typed");
	CHECK(press(keys, "Tab") && fields[1]->hasFocus() && keys->isVisible(), "Tab did not go to the next field");
	CHECK(window.height() == 700, "the keyboard made the window taller");
	CHECK(keys->dismiss() && until([&]() { return keys->isHidden(); }), "Back did not put the keyboard away");

	if (failures) {
		fprintf(stderr, "gui keyboard_test: %d of %d checks failed\n", failures, checks);
		return 1;
	}
	printf("gui keyboard_test: all %d checks passed\n", checks);
	return 0;
}
