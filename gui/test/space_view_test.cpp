/*
 * space_view_test -- what takes space on a widget, sec 2301, against a scripted node that
 * counts a moment first: kinds and conversations together, the largest first; one opened to
 * its files and back to where it was; ticked, summed and let go of; the one only this device
 * has left ticked and asked about by itself; one a rule keeps not to be ticked; a node from
 * before, and one conversation's page alone, closed.
 */

#include "../space_view.h"
#include "shot.h"

extern "C" {
#include "../../wire/cmd.h"
#include "../../wire/generated/files_local.h"
#include "../../wire/generated/files_local_build.h"
#include "../../wire/status.h"
}

#include <QApplication>
#include <QElapsedTimer>
#include <QKeyEvent>

#include <stdio.h>
#include <string.h>

static int checks, failures;

#define CHECK(cond, what)                                                                      \
	do {                                                                                   \
		checks++;                                                                      \
		if (!(cond)) {                                                                 \
			failures++;                                                            \
			fprintf(stderr, "  FAIL space_view_test.cpp:%d: %s\n", __LINE__, what); \
		}                                                                              \
	} while (0)

struct one {
	uint8_t id;
	uint64_t bytes;
	uint32_t others, heard;
	bool pinned, kept, gone;
	const char *name, *sender;
};
static one files[] = {
	{ 1, 48000000u, 2, 1, false, false, false, "the summer, all of it.mp4", "Anna" },
	{ 2, 21000000u, 0, 0, false, false, false, "only-copy.mov", "" },
	{ 3, 9000000u, 1, 1, true, false, false, "contract.pdf", "Anna" },
	{ 4, 700000u, 1, 0, false, false, false, "old.zip", "Anna" },
	{ 5, 300000u, 1, 1, false, true, false, "map.png", "Anna" },
};
static int counting = 2, old_node, asked_anyway;
static uint64_t when = 1;

static int node(void *, const uint8_t *msg, size_t len, uint8_t *reply, size_t cap, size_t *reply_len)
{
	uint8_t row[700], out[720], s[FZN_STATUS_LEN_MAX];
	uint32_t row_len = 0, n = 0;
	size_t used = 0;
	const uint8_t cmd = (uint8_t)FZN_CMD_FILES;
	const auto put = [&](const uint8_t *m, size_t size) {
		if (used + 2u + size > cap)
			return;
		reply[used++] = (uint8_t)(size >> 8);
		reply[used++] = (uint8_t)size;
		memcpy(reply + used, m, size);
		used += size;
	};
	const auto state = [&](bool counted) {
		if (fzn_files_local_space_state_build(row, sizeof row, counted, when, 30, 90, 4000000000u, 64000000000u, &row_len) == SITU_OK
		    && fzn_files_local_message_build_space_state(out, sizeof out, cmd, row, row_len, &n) == SITU_OK)
			put(out, n);
	};
	const auto kind = [&](uint8_t what, uint8_t key_byte, bool group, uint64_t number, uint64_t bytes, const char *name) {
		uint8_t key[32] = { 0 };

		key[0] = key_byte;
		if (fzn_files_local_space_row_build(row, sizeof row, what, key, group, number, bytes, (const uint8_t *)name, (uint32_t)strlen(name), &row_len)
		            == SITU_OK
		    && fzn_files_local_message_build_space_row(out, sizeof out, cmd, row, row_len, &n) == SITU_OK)
			put(out, n);
	};
	fzn_status_t code = FZN_STATUS_OK;
	const uint8_t op = len > 1 ? msg[1] : 0;

	if (old_node || len < 2 || msg[0] != cmd || op < FZN_FILES_LOCAL_OP_SPACE) {
		code = FZN_STATUS_MALFORMED;
	} else if (counting) {
		counting--;
		state(false);
	} else if (op == FZN_FILES_LOCAL_OP_SPACE) {
		uint64_t sum = 0, number = 0;

		for (const one &f : files)
			if (!f.gone) {
				sum += f.bytes;
				number++;
			}
		state(true);
		kind(FZN_RPC_SPACE_TALKS, 0, false, number + 3, sum + 5000000u, "");
		kind(FZN_RPC_SPACE_LIBRARY, 0, false, 210, 900000000u, "");
		kind(FZN_RPC_SPACE_MESSAGES, 0, false, 0, 12000000u, "");
		kind(FZN_RPC_SPACE_LOGS, 0, false, 0, 2000000u, "");
		kind(0, 0xa1, false, number, sum, "Anna");
		kind(0, 0xb2, true, 3, 5000000u, "Sunday walks");
	} else if (op == FZN_FILES_LOCAL_OP_SPACE_FILES) {
		state(true);
		for (const one &f : files) {
			uint8_t root[32] = { f.id };

			if (!f.gone && msg[2] == 0xa1
			    && fzn_files_local_space_file_build(row, sizeof row, root, f.bytes, 1700000000000u, !f.sender[0], f.others, f.heard, 1, 0, f.pinned, 0,
			                                        f.kept, (const uint8_t *)f.sender, (uint32_t)strlen(f.sender), (const uint8_t *)f.name,
			                                        (uint32_t)strlen(f.name), &row_len)
			               == SITU_OK
			    && fzn_files_local_message_build_space_file(out, sizeof out, cmd, row, row_len, &n) == SITU_OK)
				put(out, n);
		}
	} else if (op == FZN_FILES_LOCAL_OP_SPACE_FREE && len == 2u + 65u) {
		one &f = files[msg[2 + 32] - 1];
		const bool anyway = msg[2 + 64] != 0;
		const uint8_t came = f.pinned ? 4 : anyway ? 0 : !f.others ? 1 : !f.heard ? 2 : f.kept ? 3 : 0;

		asked_anyway += anyway;
		f.gone = !came;
		when += !came;
		if (fzn_files_local_space_went_build(row, sizeof row, msg + 2 + 32, came, f.bytes, nullptr, 0, &row_len) == SITU_OK
		    && fzn_files_local_message_build_space_went(out, sizeof out, cmd, row, row_len, &n) == SITU_OK)
			put(out, n);
	}
	put(s, fzn_status_write(s, sizeof s, code, code ? "no such op" : NULL));
	*reply_len = used;
	return 0;
}

static size_t says_nothing(void *, const char *, char *reply, size_t cap)
{
	return (size_t)snprintf(reply, cap, "error not scripted\n");
}

static bool settled(const fzn_space_view &v)
{
	QElapsedTimer t;

	t.start();
	/* ONE MORE ROUND than none: the list is read anew from outside the last step. */
	for (int quiet = 0; t.elapsed() < 10000 && quiet < 3; quiet = v.busy() ? 0 : quiet + 1)
		QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
	return !v.busy();
}

int main(int argc, char **argv)
{
	qputenv("QT_QPA_PLATFORM", "offscreen");
	QApplication app(argc, argv);
	fzn_gui_rpc rpc;
	bool closed = false;

	fzn_gui_rpc_init(&rpc, says_nothing, nullptr);
	rpc.c.binary_answer = node;
	rpc.c.binary_ctx = nullptr;
	fzn_space_view view(&rpc);

	view.show();
	view.refresh();
	QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
	CHECK(view.busy() && view.said() == "Counting what is kept: 33%", "how far the counting has got is not said");
	CHECK(settled(view) && view.rows()
	              == QStringList({ "The library's files\n858.3 MB", "Anna\n5 file(s), 75.3 MB", "Messages\n11.4 MB",
	                               "Sunday walks (group)\n3 file(s), 4.8 MB", "Logs\n1.9 MB" }),
	      "what is kept is not listed the largest first");
	CHECK(view.said() == "This device keeps 951.8 MB. 3.7 GB of its 59.6 GB are free. Choose a conversation to see its files.",
	      "the sum and the room left are not said");
	CHECK(view.minimumSizeHint().width() <= 320, "the view is wider than a 320 px cover screen");
	fzn_test_shot(&view, "space_view");
	view.show();
	/* A KIND OPENS NOTHING. */
	CHECK(view.choose("Messages") && !view.busy() && view.rows().size() == 5, "a kind was opened as a conversation is");

	CHECK(view.choose("Anna") && settled(view) && view.rows().size() == 5 && view.said() == "Anna: 5 file(s) here, 75.3 MB.", "a conversation did not open to its files");
	CHECK(view.rows()[0].startsWith("the summer, all of it.mp4\n45.8 MB, from Anna, ") && view.rows()[0].endsWith("\nAlso on 2 other device(s) of yours."),
	      "a file does not say how large, whose and where else it is");
	CHECK(view.rows()[1].contains("from you") && view.rows()[1].endsWith("\nOnly on this device.")
	              && view.rows()[3].endsWith("\nAlso on 1 device(s) of yours not heard from for a month."),
	      "a file only this device has is not marked");
	CHECK(!view.may_let_go() && view.sum() == "No file is chosen yet.", "nothing chosen may be let go of");
	/* ONE A RULE KEEPS is not ticked, and why is said. */
	CHECK(view.choose("contract.pdf") && view.ticked().isEmpty() && view.sum().startsWith("contract.pdf stays"), "a file a rule keeps was ticked");
	view.choose_safe();
	CHECK(view.ticked().size() == 2 && view.ticked()[0][0] == 1 && view.ticked()[1][0] == 5, "what is elsewhere too was not what was chosen");
	CHECK(view.choose("only-copy.mov") && view.choose("old.zip") && view.sum() == "4 file(s) chosen, 66.8 MB.", "the sum of what is ticked is not said");
	fzn_test_shot(&view, "space_view_files");
	view.show();

	/* LET GO OF: the safe one goes, each other stays ticked, and nothing was forced. */
	CHECK(view.let_go() && settled(view) && files[0].gone && !files[1].gone && !files[3].gone && !files[4].gone && !asked_anyway,
	      "a file only this device has went with the others, or one that could go did not");
	CHECK(view.said().startsWith("1 file(s) let go of here, 45.8 MB freed.\n1 file(s) only this device has:")
	              && view.said().contains("1 file(s) only on devices of yours not heard from for a month.") && view.said().contains("1 file(s) in a line you keep."),
	      "what came of it is not said");
	CHECK(view.rows().size() == 4 && view.ticked().size() == 3 && view.anyway() == "Let go of 3 all the same", "the ones left are not asked about separately");
	fzn_test_shot(&view, "space_view_left");
	view.show();
	/* A CHOICE CHANGED is a new question. */
	CHECK(view.choose("map.png") && view.anyway().isEmpty() && view.ticked().size() == 2, "the button for the ones left outlived another choice");
	CHECK(!view.let_go_anyway(), "files were let go of all the same that nobody was asked about");
	CHECK(view.let_go() && settled(view) && view.anyway() == "Let go of 2 all the same" && view.let_go_anyway() && settled(view) && files[1].gone
	              && files[3].gone && asked_anyway == 2 && view.rows().size() == 2 && view.anyway().isEmpty(),
	      "the ones asked about did not go when said again");

	/* BACK by Escape, to the row it was opened from. */
	{
		QKeyEvent esc(QEvent::KeyPress, Qt::Key_Escape, Qt::NoModifier);

		QCoreApplication::sendEvent(&view, &esc);
		CHECK(settled(view) && view.rows().size() == 5 && view.rows().value(2).startsWith("Anna\n2 file(s)"), "Escape did not lead back to all of it");
		auto *list = view.findChild<QListWidget *>();
		CHECK(list && list->currentRow() == 2, "back from a conversation the place was lost");
	}
	/* ONE CONVERSATION'S ALONE, and a group with no file here. */
	view.on_close([&closed]() { closed = true; });
	view.open_only(QByteArray(1, (char)0xb2) + QByteArray(31, 0), "@Sunday walks");
	CHECK(settled(view) && view.rows().isEmpty() && view.said() == "No file of Sunday walks (group) is on this device.", "an empty conversation is not said to be");
	view.back();
	CHECK(closed, "the page of one conversation did not close");
	/* A NODE FROM BEFORE. */
	old_node = 1;
	view.refresh();
	CHECK(settled(view) && view.said() == "The fuzznet on this device is too old to say what takes space.", "a node from before is not said to be");

	if (failures) {
		fprintf(stderr, "space_view: %d of %d checks failed\n", failures, checks);
		return 1;
	}
	printf("space_view: all %d checks passed\n", checks);
	return 0;
}
