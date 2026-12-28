/* Told who has a say, sec 1874, from a scripted node: each change in words, the new ones
 * shown and known by one press, the line for a notice bar, and a node that has none. */
#include "../power_view.h"
#include "shot.h"

#include <QApplication>

#include <stdio.h>
#include <string.h>

static int checks, failures;

#define CHECK(ok, why) \
	do { \
		checks++; \
		if (!(ok)) { \
			failures++; \
			fprintf(stderr, "  FAIL power_view_test.cpp:%d: %s\n", __LINE__, why); \
		} \
	} while (0)

#define CARA "4444444444444444444444444444444444444444444444444444444444444444"
#define NAS "2222222222222222222222222222222222222222222222222222222222222222"
#define TAB "3333333333333333333333333333333333333333333333333333333333333333"
/* THIS PERSON, `get identity`'s second key: their first device's too. */
#define SELF "0caa3c391b4d40a30000000000000000000000000000000000000000000000ff"

static QByteArray rows, last;
static int unseen, shown;
static bool old, refused, silent;

static size_t node(void *, const char *line, char *reply, size_t cap)
{
	const QByteArray l(line);

	if (silent)
		return 0;
	if (old)
		return (size_t)snprintf(reply, cap, "unsupported\n");
	if (l == "list power 0")
		return (size_t)snprintf(reply, cap, "ok %d 0 %d 0%s\n", unseen, shown, rows.constData());
	if (l.startsWith("set power seen ")) {
		if (refused)
			return (size_t)snprintf(reply, cap, "error not now\n");
		last = l;
		rows.replace(",new,", ",seen,");
		unseen = 0;
		return (size_t)snprintf(reply, cap, "ok 1\n");
	}
	if (l == "get identity")
		return (size_t)snprintf(reply, cap, "ok " TAB " " SELF "\n");
	if (l == "list contact 0")
		return (size_t)snprintf(reply, cap, "ok 1 0 cara," CARA "\n");
	if (l.startsWith("list sibling"))
		return (size_t)snprintf(reply, cap, "ok 2 0 " NAS ",127.0.0.1:4000,paired,3,nas " TAB ",127.0.0.1:4001,paired,3,tablet\n");
	return (size_t)snprintf(reply, cap, "unsupported\n");
}

int main(int argc, char **argv)
{
	qputenv("QT_QPA_PLATFORM", "offscreen");
	QApplication app(argc, argv);
	fzn_power_view v(node, nullptr);

	v.resize(340, 480);
	v.show();
	CHECK(v.refresh() && !v.count() && v.rows().isEmpty() && fzn_power_notice(node, nullptr).isEmpty(), "with no change there is news");

	rows = " device," TAB ",there,1797000300," NAS ",new,- rule,01234567,there,1797000200," NAS
	       ",new,look%20everything%20all%20fuzznet:" CARA " charge," NAS ",there,1797000100,-,seen,- rule,89abcdef,gone,1797000000,-,seen,manage%20raid%200123456789abcdef,0%20login:al";
	/* The escape's own comma, as the node writes it. */
	rows.replace("abcdef,0%20", "abcdef%2c0123456789abcde0%20");
	unseen = 2;
	shown = 4;
	CHECK(v.refresh() && v.count() == 4 && v.unseen() == 2 && v.rows().size() == 2, "the new ones are not shown, or the earlier are");
	CHECK(v.rows()[0].endsWith(": nas (22222222) let tablet (33333333) in as a device of yours"), "a device let in is not said in words");
	CHECK(v.rows()[1].endsWith(": nas (22222222) made a rule: cara may look at everything on every machine"), "a rule is not said in words");
	fzn_test_shot(&v, "power_view");
	CHECK(fzn_power_notice(node, nullptr).startsWith("2 change(s) to your devices; the last, 2026-") && fzn_power_notice(node, nullptr).contains("let tablet"),
	      "the line for a notice bar says something else");
	v.show_earlier(true);
	CHECK(v.rows().size() == 4 && v.rows()[2].endsWith(": nas (22222222) was put in charge")
	              && v.rows()[3].endsWith(": Not so any more: al may manage raid on 2 machine(s)"),
	      "the earlier ones are not shown as asked");
	v.show_earlier(false);

	refused = true;
	CHECK(!v.known() && v.status().contains("not now") && v.unseen() == 2, "a refusal is not said");
	refused = false;
	CHECK(v.known() && last == "set power seen 1797000300" && !v.unseen() && v.rows().isEmpty() && v.count() == 4 && fzn_power_notice(node, nullptr).isEmpty(),
	      "what a person knows of is news still");
	/* THIS PERSON AS YOU, sec 1985: a device newly joined read its person, by
	 * key, putting itself in charge. */
	rows = " device," TAB ",there,1797000500," SELF ",new,- charge," SELF ",there,1797000400," SELF ",new,-";
	unseen = 2;
	shown = 2;
	CHECK(v.refresh() && v.rows().size() == 2 && v.rows()[0].endsWith(": You let tablet (33333333) in as a device of yours")
	              && v.rows()[1].endsWith(": You have been in charge since your estate began"),
	      "this person's own doing was not said as theirs");
	/* NONE, AND NOT READ, told apart: sec 2162. A node of before has none. */
	{
		QString text;

		CHECK(fzn_power_notice_read(node, nullptr, &text) && text.startsWith("2 change(s)"), "changes were not read");
		silent = true;
		CHECK(!fzn_power_notice_read(node, nullptr, &text) && text.isEmpty(), "a node that did not answer was read as none");
		silent = false;
		old = true;
		CHECK(fzn_power_notice_read(node, nullptr, &text) && text.isEmpty(), "a node of before was read as no answer");
		old = false;
	}
	/* A NODE OF BEFORE THIS. */
	old = true;
	CHECK(v.refresh() && !v.count() && v.status().isEmpty() && fzn_power_notice(node, nullptr).isEmpty(), "a node that tells nothing is an error");
	printf("power_view_test: %d checks, %d failure(s)\n", checks, failures);
	return failures != 0;
}
