/* The apps that use this device, sec 1928, from a scripted node: none, a list chosen and read
 * out before anything is done, one let in and its card shown, listed with what it may do, and
 * let go. */
#include "../clients_view.h"
#include "shot.h"

#include <QApplication>
#include <QDir>
#include <QFile>
#include <QTemporaryDir>

#include <stdio.h>
#include <string.h>

static int checks, failures;

#define CHECK(ok, why) \
	do { \
		checks++; \
		if (!(ok)) { \
			failures++; \
			fprintf(stderr, "  FAIL clients_view_test.cpp:%d: %s\n", __LINE__, why); \
		} \
	} while (0)

#define APP "5555555555555555555555555555555555555555555555555555555555555555"
#define OTHER "6666666666666666666666666666666666666666666666666666666666666666"

static QStringList asked;
static bool in;
/* A SECOND APP LET IN, AND NOT ANSWERED FOR (sec 2028). */
static bool silent_in, other_in;
/* MORE APPS THAN A FIXED TABLE HELD, sec 2163. */
static int many;

static size_t node(void *, const char *line, char *reply, size_t cap)
{
	const QByteArray l(line);
	QByteArray r = "unsupported";

	asked << QString::fromUtf8(l);
	if (l == "list client" && many) {
		r = "ok " + QByteArray::number(many);
		for (int i = 0; i < many; i++)
			r += " " + QByteArray::number(i, 16).rightJustified(64, '5') + ",a,events:look";
	} else if (l == "list client" && other_in)
		r = in ? "ok 2 " APP ",hydra,events:look,object:use " OTHER ",netcfgd,events:look"
		       : "ok 1 " OTHER ",netcfgd,events:look";
	else if (l == "list client")
		r = in ? "ok 1 " APP ",hydra,events:look,object:use" : "ok 0";
	else if (l == "add client ef56 netcfgd events:look" && silent_in) {
		other_in = true;
		return 0;
	} else if (l == "remove client " OTHER) {
		other_in = false;
		r = "ok";
	}
	else if (l == "add client ab12 hydra events:look object:use") {
		in = true;
		r = "ok FZP1:THECARD";
	} else if (l.startsWith("add client ")) {
		r = "error already paired here, as a contact's device or a client";
	} else if (l == "remove client " APP) {
		in = false;
		r = "ok";
	}
	return (size_t)snprintf(reply, cap, "%s\n", r.constData());
}

static QString written(const QTemporaryDir &dir, const char *name, const char *text)
{
	const QString path = dir.filePath(QString::fromLatin1(name));
	QFile f(path);
	if (f.open(QIODevice::WriteOnly))
		f.write(text);
	return path;
}

int main(int argc, char **argv)
{
	qputenv("QT_QPA_PLATFORM", "offscreen");
	QApplication app(argc, argv);
	QTemporaryDir dir;
	fzn_clients_view v(node, nullptr);

	v.resize(360, 420);
	v.show();
	CHECK(v.refresh() && v.apps().isEmpty(), "an app is listed where none is let in");

	/* A LIST READ OUT before anything is done; one that does not read lets nothing in. */
	v.set_code(QStringLiteral("ab12"));
	v.set_list_file(written(dir, "bad.list", "Hydra events"));
	CHECK(v.asks().isEmpty() && !v.let_in() && !asked.filter("add client").size(), "a list that does not read was sent");
	v.set_list_file(written(dir, "hydra.list", "# hydra's\nhydra\n  events:look\n  object\n"));
	CHECK(v.asks() == "hydra asks to look at events, use object.", "what the list asks is not said");
	CHECK(asked.filter("add client").isEmpty(), "choosing a list let the app in");

	/* LET IN, and its card to give it. */
	CHECK(v.let_in() && v.card() == "FZP1:THECARD" && v.status().startsWith("Let in."), "the app is not let in, or its card not shown");
	CHECK(v.apps() == QStringList{ "hydra, which may look at events, use object" }, "what the app may do is not listed");
	fzn_test_shot(&v, "clients_view");
	/* THE CARD KEPT UNTIL IT IS GIVEN, sec 2028: another let in would put it out. */
	v.set_code(QStringLiteral("cd34"));
	CHECK(!v.let_in() && v.card() == "FZP1:THECARD" && v.status().contains("not given"),
	      "a card not yet given was lost to the next app let in");
	v.card_given();
	CHECK(v.card().isEmpty(), "a card given stayed on the screen");
	CHECK(!v.let_in() && v.status().startsWith("Not let in: already paired"), "why it was not let in is not said");
	/* NOT ANSWERED FOR, sec 2028: the node lets the app in, and nobody saw its card. */
	silent_in = true;
	v.set_code(QStringLiteral("ef56"));
	v.set_list_file(written(dir, "netcfgd.list", "netcfgd\n  events:look\n"));
	CHECK(!v.let_in() && v.card().isEmpty() && v.status().contains("netcfgd") && v.status().contains("card")
	              && v.status().contains("Let it go"),
	      "an app let in whose card nobody saw was not said, nor what to do");
	silent_in = false;
	CHECK(v.let_go() && !other_in && v.apps().size() == 1, "the app whose card nobody saw was not the one chosen to let go");

	/* LET GO at one press. */
	CHECK(!v.let_go(), "an app went with none chosen");
	v.choose(0);
	CHECK(v.let_go() && !in && v.apps().isEmpty() && v.status() == "Let go: hydra. It does nothing here any more.", "the app was not let go");
	/* EVERY APP LET IN, past a fixed table's 32. sec 2163. */
	many = 100;
	CHECK(v.refresh() && v.apps().size() == many, "of a hundred apps let in, some are not listed");
	printf("clients_view_test: %d checks, %d failure(s)\n", checks, failures);
	return failures != 0;
}
