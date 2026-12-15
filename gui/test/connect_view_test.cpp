/* Which machine a window configures, sec 1834: the machines listed, one
 * chosen, a line asked of it through this one's node and its answer read; and
 * answering, silent and refusing each said, the last with its button. */
#include "../connect_view.h"
#include "../rpc_ask.h"
#include "shot.h"

#include <QApplication>
#include <QComboBox>

#include <stdio.h>
#include <string.h>

static int checks, failures;

#define CHECK(ok, why) \
	do { \
		checks++; \
		if (!(ok)) { \
			failures++; \
			fprintf(stderr, "  FAIL connect_view_test.cpp:%d: %s\n", __LINE__, why); \
		} \
	} while (0)

#define SELF "1111111111111111111111111111111111111111111111111111111111111111"
#define BACKUP "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
#define PHONE "2222222222222222222222222222222222222222222222222222222222222222"

static bool off, allowed;
static char last[600];

static size_t node(void *ctx, const char *line, char *reply, size_t cap)
{
	(void)ctx;
	if (off)
		return 0;
	snprintf(last, sizeof last, "%s", line);
	if (!strcmp(line, "get identity"))
		return (size_t)snprintf(reply, cap, "ok " SELF " " SELF "\n");
	if (!strcmp(line, "list sibling 0"))
		return (size_t)snprintf(reply, cap, "ok 2 0 " BACKUP ",192.0.2.3:4000,paired,9,backup03 " PHONE ",-,paired,9,-\n");
	if (!strcmp(line, "rrpc line at " BACKUP " get identity"))
		return allowed ? (size_t)snprintf(reply, cap, "ok ok%%20" BACKUP "%%20" SELF "%%0a\n")
		               : (size_t)snprintf(reply, cap, "ok denied%%20not%%20there%%0a\n");
	if (!strcmp(line, "rrpc line at " BACKUP " set setting host host/idle-off 600"))
		return (size_t)snprintf(reply, cap, "ok ok%%0a\n");
	if (!strncmp(line, "rrpc line at " PHONE, 13 + 64))
		return (size_t)snprintf(reply, cap, "error the host did not answer\n");
	if (!strcmp(line, "set setting host=" BACKUP " remote/admin on")) {
		allowed = true;
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	return (size_t)snprintf(reply, cap, "unsupported\n");
}

int main(int argc, char **argv)
{
	qputenv("QT_QPA_PLATFORM", "offscreen");
	QApplication app(argc, argv);
	fzn_connect_view v(node, nullptr);
	auto *box = v.findChild<QComboBox *>();
	char reply[600];
	int changes = 0;

	v.on_changed([&]() { changes++; });
	CHECK(v.answering() && v.chosen().isEmpty() && v.status() == QStringLiteral("Configuring this machine."),
	      "it did not begin at this machine, answering");
	CHECK(box && box->count() == 3 && box->itemText(1) == "backup03" && box->itemText(2) == "a device 22222222",
	      "this user's machines are not listed, by name where they have one");
	CHECK(fzn_connect_view::ask(v.ask_ctx(), "list sibling 0", reply, sizeof reply) && !strcmp(last, "list sibling 0"),
	      "a page's line was not asked of this machine as it stands");

	/* REFUSED, and let: the button is this machine's setting of that one. */
	CHECK(!v.choose(BACKUP) && changes == 1 && v.offers_to_let()
	              && v.status() == QStringLiteral("backup03 takes no changes from your other devices."),
	      "a machine refusing was not said to, or not offered to be let");
	CHECK(v.let_it() && !strcmp(last, "set setting host=" BACKUP " remote/admin on") && !v.offers_to_let(),
	      "letting it was not asked of this machine");
	CHECK(v.choose(BACKUP) && changes == 1 && v.status() == QStringLiteral("Configuring backup03.") && !v.offers_to_let(),
	      "let, the machine is not the one configured");
	{
		const size_t n = fzn_connect_view::ask(v.ask_ctx(), "set setting host host/idle-off 600\n", reply, sizeof reply);
		CHECK(n == 3 && !memcmp(reply, "ok\n", 3)
		              && !strcmp(last, "rrpc line at " BACKUP " set setting host host/idle-off 600"),
		      "a page's line did not go to the machine chosen, or its answer did not come back");
	}
	{
		/* THE TYPED CLIENT on it, as a page makes one. */
		fzn_gui_rpc page;
		const char *rest = nullptr;
		size_t rest_len = 0;

		fzn_gui_rpc_init(&page, fzn_connect_view::ask, v.ask_ctx());
		CHECK(fzn_rpc_node(&page.c, "get", "identity", 8, &rest, &rest_len) == FZN_RPC_OK && rest_len >= 64
		              && !memcmp(rest, BACKUP, 64),
		      "a page's typed client was not answered by the machine chosen");
	}

	/* SWITCHED OFF, in this node's words; and the way back. */
	CHECK(!v.choose(PHONE) && !v.offers_to_let() && v.status().startsWith("a device 22222222 is not reached: "),
	      "a machine that did not answer was not told from one refusing");
	v.refresh();
	CHECK(v.chosen() == PHONE && box->currentIndex() == 2, "the machine chosen was lost when the list was read again");
	CHECK(v.choose(QString()) && changes == 3 && v.chosen().isEmpty(), "this machine could not be gone back to");
	CHECK(!v.choose("not a key") && v.chosen().isEmpty(), "a key that is none was chosen");
	off = true;
	v.refresh();
	CHECK(!v.answering() && v.status() == QStringLiteral("This machine's node did not answer."),
	      "this machine's own node silent was not said");
	off = false;
	v.choose(BACKUP);
	fzn_test_shot(&v, "connect_view");
	if (failures) {
		fprintf(stderr, "connect_view_test: %d of %d checks failed\n", failures, checks);
		return 1;
	}
	printf("connect_view_test: all %d checks passed\n", checks);
	return 0;
}
