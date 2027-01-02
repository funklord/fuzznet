/* Is it really them, sec 1873, from a scripted node: the number shown and as a code, the
 * other's typed and read off a picture, the same and another, and said to be checked. */
#include "../check_view.h"
#include "../qr_view.h"
#include "shot.h"

#include <QApplication>
#include <QImage>
#include <QLineEdit>
#include <QPainter>
#include <QPushButton>

#include <stdio.h>
#include <string.h>

static int checks, failures;

#define CHECK(ok, why) \
	do { \
		checks++; \
		if (!(ok)) { \
			failures++; \
			fprintf(stderr, "  FAIL check_view_test.cpp:%d: %s\n", __LINE__, why); \
		} \
	} while (0)

#define NUMBER "012345678901234567890123456789012345678901234567890123456789"
#define OTHER "112345678901234567890123456789012345678901234567890123456789"
#define BOB "1111111111111111111111111111111111111111111111111111111111111111"

static QByteArray last;
static bool checked, refused;
static int blocks;

static size_t node(void *, const char *line, char *reply, size_t cap)
{
	const QByteArray l(line);

	if (l.startsWith("set contact-check ")) {
		if (refused)
			return (size_t)snprintf(reply, cap, "error this host may not set it\n");
		last = l;
		checked = l.endsWith(" yes");
	}
	if (l == "get contact-check " BOB || l.startsWith("set contact-check " BOB " "))
		return (size_t)snprintf(reply, cap, "ok " NUMBER " %s\n", checked ? "1797000000" : "0");
	return (size_t)snprintf(reply, cap, "error no such contact\n");
}

/* Their screen, as a camera sees it. */
static QImage screen(const QString &text)
{
	fzn_qr_view qr;

	qr.show_text(text, FZN_QR_LEVEL_M);
	qr.resize(500, 500);
	QImage on(560, 560, QImage::Format_RGB32);
	on.fill(Qt::white);
	QPainter p(&on);
	qr.render(&p, QPoint(30, 30));
	return on;
}

int main(int argc, char **argv)
{
	qputenv("QT_QPA_PLATFORM", "offscreen");
	QApplication app(argc, argv);
	fzn_check_view v(node, nullptr);

	v.resize(340, 560);
	v.show();
	CHECK(!v.show_for(QString(), QString()) && v.number().isEmpty() && !v.compare(NUMBER) && !v.say_checked(true) && last.isEmpty(),
	      "nobody has a number, or is checked");
	CHECK(v.show_for(BOB, "bob") && v.number().startsWith("01234  56789  01234\n56789") && v.number().count('\n') == 3 && !v.checked_s(),
	      "the number is not shown in fives");
	fzn_test_shot(&v, "check_view");

	/* THEIRS, AS THEY SENT IT: the same, and kept. */
	CHECK(!v.compare("12345") && v.status().contains("60 digits") && last.isEmpty(), "what is no number was compared");
	CHECK(v.compare("01234 56789 01234 56789 01234 56789 01234 56789 01234 56789 01234 56789") && last == "set contact-check " BOB " yes"
	              && v.checked_s() == 1797000000u && v.status().startsWith("The same"),
	      "the same number was not kept as checked");
	/* POLLED, the answer stays. */
	CHECK(v.show_for(BOB, "bob") && v.status().startsWith("The same"), "a refresh wiped the answer");
	/* ANOTHER: said, and what was said before unsaid. */
	CHECK(!v.compare(OTHER) && v.status().startsWith("NOT the same") && v.status().contains("bob") && last == "set contact-check " BOB " no"
	              && !v.checked_s(),
	      "another number passed, or left them checked");

	/* HEARD AS ANOTHER, sec 2410: what to do said, and the way to block them where there is one. */
	CHECK(!v.block_offered(), "a way to block is offered that the host has not");
	v.on_block([]() { return ++blocks > 0; });
	CHECK(v.say_checked(true) && !v.block_offered(), "one who is checked is offered to block");
	v.say_different();
	CHECK(!v.checked_s() && last == "set contact-check " BOB " no" && v.status().startsWith("NOT the same") && v.status().contains("ring them another way")
	              && v.block_offered(),
	      qPrintable("a number heard as another is answered with " + v.status()));
	for (const QSize &size : { QSize(320, 560), QSize(640, 360), QSize(900, 700) }) {
		/* TWICE: the first is held to what the number over the code needed. */
		for (int i = 0; i < 2; i++) {
			v.resize(size);
			QApplication::processEvents();
		}
		CHECK(v.width() == size.width(), qPrintable(QString("the page is %1 px wide on %2").arg(v.width()).arg(size.width())));
		const QWidget *code = nullptr, *field = v.findChild<QLineEdit *>();
		for (const QWidget *w : v.findChildren<QWidget *>())
			if (w->accessibleName().startsWith("The number as a code"))
				code = w;
		CHECK(v.height() == size.height() && code && field && code->geometry().bottom() < field->geometry().top() && code->height() >= 100,
		      qPrintable(QString("the code is covered, or the page too high, on %1: %2").arg(size.width()).arg(v.height())));
		if (const char *dir = getenv("FZN_SHOT_DIR"); dir && *dir) {
			(void)v.grab().save(QString("%1/check_exact_%2.png").arg(dir).arg(size.width()));
			fzn_test_dark dark;
			QApplication::processEvents();
			(void)v.grab().save(QString("%1/check_exact_%2_dark.png").arg(dir).arg(size.width()));
		}
	}
	fzn_test_shot(&v, "check_view_different");
	v.resize(340, 560);
	for (QPushButton *b : v.findChildren<QPushButton *>())
		if (b->text() == "Block")
			b->click();
	CHECK(blocks == 1 && !v.block_offered(), "they could not be blocked from there, or can twice");

	if (QPushButton *scan = nullptr; true) {
		for (QPushButton *b : v.findChildren<QPushButton *>())
			if (b->text().contains("Scan"))
				scan = b;
		CHECK(scan, "there is no way to scan theirs");
	}
#ifdef FZN_QR_DECODE_ON
	CHECK(v.scan_frame(screen("FZK1:" NUMBER)) && v.checked_s() == 1797000000u, "their screen was not read");
	CHECK(!v.scan_frame(screen("FZC1:AAAA")) && v.status().contains("another") && v.checked_s(), "a card was read as a number");
	CHECK(!v.scan_frame(screen("FZK1:" OTHER)) && v.status().startsWith("NOT the same"), "another's screen passed");
#else
	(void)screen;
#endif
	/* BY EAR, with the button; and a refusal in the node's words. */
	CHECK(v.say_checked(true) && v.checked_s() && v.say_checked(false) && !v.checked_s(), "a person's own word is not kept");
	refused = true;
	CHECK(!v.compare(NUMBER) && !v.checked_s() && v.status().contains("may not set it"), "a refusal is not said");
	CHECK(!v.show_for(QString(64, '2'), "eve") && v.number().isEmpty() && v.status().contains("no such contact"), "a contact there is none of has a number");
	printf("check_view_test: %d checks, %d failure(s)\n", checks, failures);
	return failures != 0;
}
