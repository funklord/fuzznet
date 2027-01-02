/*
 * group_code_view_test -- joining a group by a code, both ends on widgets, sec 2270, against a node
 * of its own behind the client's binary hook: a code made, read again, taken back; what is said of
 * it; one looked at before anything is asked; a name wanted where none was said before; the
 * asking shown until the group is there, or refused and let go of.
 */

#include "../group_code_view.h"
#include "../group_join_view.h"
#include "picture_node.h"
#include "shot.h"

#include <QApplication>
#include <QClipboard>
#include <QLineEdit>
#include <QPushButton>

#include <stdio.h>

static int checks, failures;

#define CHECK(cond, what)                                                                          \
	do {                                                                                       \
		checks++;                                                                          \
		if (!(cond)) {                                                                     \
			failures++;                                                                \
			fprintf(stderr, "  FAIL group_code_view_test.cpp:%d: %s\n", __LINE__, what); \
		}                                                                                  \
	} while (0)

static const QByteArray group(32, '\x7a');

/* THE NODE: one group's code, and one group asked to join. */
struct code_node {
	QMutex lock;
	QByteArray text, self, looked;
	unsigned used = 0, days = 0;
	bool refuses = false, old = false;
	int state = 0; /* of the join, 0 for none; `looked_state` of a code looked at */
	int looked_state = 0;
	QByteArray why, me;
	int asked = 0;

	static int answer(void *ctx, const uint8_t *msg, size_t len, uint8_t *reply, size_t cap, size_t *reply_len)
	{
		auto *n = static_cast<code_node *>(ctx);
		QMutexLocker hold(&n->lock);
		uint8_t body[2200], out[2210], s[FZN_STATUS_LEN_MAX];
		uint32_t body_len = 0, out_len = 0;
		fzn_status_t code = FZN_STATUS_OK;
		const char *why = nullptr;
		size_t used = 0;
		const auto put = [&](const uint8_t *m, size_t size) {
			if (used + 2u + size > cap)
				return;
			reply[used++] = (uint8_t)(size >> 8);
			reply[used++] = (uint8_t)size;
			memcpy(reply + used, m, size);
			used += size;
		};
		const auto join = [&](int state) {
			static const uint8_t owner[32] = { 0xad };

			if (fzn_contacts_local_group_join_row_build(body, sizeof body, (const uint8_t *)group.constData(), (uint8_t)state, 9000u,
			                                            (const uint8_t *)"Sunday walk", 11u, (const uint8_t *)"Ada", 3u, owner,
			                                            (const uint8_t *)n->why.constData(), (uint32_t)n->why.size(), &body_len)
			            == SITU_OK
			    && fzn_contacts_local_message_build_group_join_row(out, sizeof out, FZN_CMD_CONTACTS, body, body_len, &out_len)
			               == SITU_OK)
				put(out, out_len);
		};

		n->asked++;
		if (n->old || len < 2u || msg[0] != FZN_CMD_CONTACTS) {
			code = FZN_STATUS_MALFORMED;
		} else if (n->refuses) {
			code = FZN_STATUS_ERROR;
			why = "only somebody in charge of the group lets people in";
		} else if (msg[1] == FZN_CONTACTS_LOCAL_OP_GROUP_CODE && len == 35u) {
			if (msg[34]) {
				n->days = msg[34];
				n->text = "FZG1:MADEFOR" + QByteArray::number(msg[34]);
			}
			if (fzn_contacts_local_group_code_row_build(body, sizeof body, msg + 2, 1800000000u, n->used,
			                                            (const uint8_t *)n->text.constData(), (uint32_t)n->text.size(), &body_len)
			            == SITU_OK
			    && fzn_contacts_local_message_build_group_code_row(out, sizeof out, FZN_CMD_CONTACTS, body, body_len, &out_len)
			               == SITU_OK)
				put(out, out_len);
		} else if (msg[1] == FZN_CONTACTS_LOCAL_OP_GROUP_CODE_END) {
			n->text.clear();
		} else if (msg[1] == FZN_CONTACTS_LOCAL_OP_GROUP_JOIN && len > 6u) {
			n->looked = QByteArray((const char *)msg + 6 + msg[3], (int)len - 6 - msg[3]);
			if (msg[2]) {
				n->self = QByteArray((const char *)msg + 4, msg[3]);
				n->state = FZN_RPC_GROUP_JOIN_ASKING;
			}
			join(msg[2] ? n->state : n->looked_state);
		} else if (msg[1] == FZN_CONTACTS_LOCAL_OP_GROUP_JOINS) {
			if (n->state)
				join(n->state);
		} else if (msg[1] == FZN_CONTACTS_LOCAL_OP_GROUP_JOIN_END) {
			n->state = 0;
		} else if (msg[1] == FZN_CONTACTS_LOCAL_OP_NAMES) {
			static const uint8_t own[32] = { 0 };

			if (!n->me.isEmpty()
			    && fzn_contacts_local_name_row_build(body, sizeof body, own, (const uint8_t *)n->me.constData(), (uint32_t)n->me.size(),
			                                         &body_len)
			               == SITU_OK
			    && fzn_contacts_local_message_build_name_row(out, sizeof out, FZN_CMD_CONTACTS, body, body_len, &out_len) == SITU_OK)
				put(out, out_len);
		} else {
			code = FZN_STATUS_MALFORMED;
		}
		put(s, fzn_status_write(s, sizeof s, code, why));
		*reply_len = used;
		return FZN_RPC_OK;
	}
	template <typename F> void with(F f)
	{
		QMutexLocker hold(&lock);

		f();
	}
};

static size_t silent(void *, const char *, char *, size_t) { return 0; }

/* WHAT IS ASKED, once what was asked before it is answered: called no more after it began. */
template <typename F> static bool begun(F f)
{
	bool yes = false;

	return picture_until([&]() { return yes = yes || f(); });
}

static QPushButton *button(QWidget *in, const QString &text)
{
	for (QPushButton *b : in->findChildren<QPushButton *>())
		if (b->text() == text)
			return b;
	return nullptr;
}

static void test_the_code()
{
	/* OUTLIVES THE VIEW, whose threads may be asking it yet. */
	static code_node node;
	fzn_group_code_view w(silent, nullptr);

	w.answer_binary(code_node::answer, &node);
	w.resize(380, 520);
	w.show();
	CHECK(!w.read(), "a code of no group was asked for");
	w.set_group(group, "Sunday walk");
	QPushButton *make = button(&w, "Make a code"), *copy = button(&w, "Copy the code"), *end = button(&w, "Take it back");
	CHECK(make && copy && end && !make->isEnabled(), "one is made before it is known whether one is open");
	CHECK(w.read() && picture_until([&]() { return make->isEnabled(); }) && w.code().isEmpty() && !copy->isVisible() && !end->isVisible(),
	      "none open, and it is not so shown");
	fzn_test_shot(&w, "group_code_none");
	make->click();
	CHECK(picture_until([&]() { return w.code() == "FZG1:MADEFOR7"; }) && copy->isVisible() && end->isVisible(),
	      "a code good for a week was not made");
	CHECK(w.said().contains("Sunday walk") && w.said().contains("while this device is on") && w.said().contains("Nobody has come in"),
	      "what a code does is not said");
	fzn_test_shot(&w, "group_code_open");
	fzn_test_heard().clear();
	copy->click();
	CHECK(picture_until([&]() { return fzn_test_heard().join(' ').contains("The code is copied"); }),
	      "that the code is copied is heard by nobody"); /* sec 2450 */
	CHECK(QApplication::clipboard()->text() == "FZG1:MADEFOR7" && w.status().startsWith("The code is copied"), "the code was not copied");
	/* THE ONE SENT OUT STOPS WORKING, so asked again. */
	node.with([&]() { node.days = 0; });
	make->click();
	QCoreApplication::processEvents();
	CHECK(w.status().startsWith("Press New code again") && !node.days, "one press put an end to the code sent out");
	make->click();
	CHECK(picture_until([&]() { return node.days == 7u; }), "a second press makes no new one");
	node.with([&]() { node.used = 2; });
	CHECK(begun([&]() { return w.read(); }) && picture_until([&]() { return w.said().contains("2 people came in by it"); }),
	      "how many came by it is not said");
	end->click();
	CHECK(w.status().startsWith("Press Take it back again"), "one press took it back");
	end->click();
	CHECK(picture_until([&]() { return w.code().isEmpty(); }) && !copy->isVisible(), "the code is not taken back");
	node.with([&]() { node.refuses = true; });
	make->click();
	CHECK(picture_until([&]() { return w.status() == "No code was made: only somebody in charge of the group lets people in"; }),
	      "why none was made is not said");
	node.with([&]() { node.refuses = false; });
	(void)begun([&]() { return w.make(1); });
	(void)picture_until([&]() { return !w.code().isEmpty(); });
	w.set_group(QByteArray(32, '\x11'), "Another");
	CHECK(w.code().isEmpty() && !make->isEnabled() && w.status().isEmpty(), "another group is shown this one's code");
}

static void test_the_joining()
{
	/* OUTLIVES THE VIEW, whose threads may be asking it yet. */
	static code_node node;
	fzn_group_join_view w(silent, nullptr);
	QString in;

	w.answer_binary(code_node::answer, &node);
	w.on_joined([&](const QString &g) { in = g; });
	w.resize(380, 360);
	w.show();
	QPushButton *next = button(&w, "Next"), *join = button(&w, "Join");
	QLineEdit *line = nullptr, *name = nullptr;
	for (QLineEdit *e : w.findChildren<QLineEdit *>())
		(e->accessibleName() == "The group's code" ? line : name) = e;
	CHECK(next && join && line && name, "fixture: the line and the buttons");
	if (!next || !join || !line || !name)
		return;
	CHECK(fzn_group_join_view::is_code(" FZG1:AB") && !fzn_group_join_view::is_code("FZC1:AB"), "a card is a group's code");
	next->click();
	CHECK(w.status().startsWith("Paste the code") && !node.asked, "nothing was looked at");
	/* WRAPPED, as a mail carries it. */
	line->setText("FZG1:AB CD");
	next->click();
	CHECK(picture_until([&]() { return w.may_join(); }) && w.about() == "Join Sunday walk, by ~Ada?" && node.looked == "FZG1:ABCD"
	              && !node.state && w.name_wanted(),
	      "whose group it is is not said, or it was asked already");
	fzn_test_shot(&w, "group_join_about");
	join->click();
	CHECK(w.status().startsWith("Give your name") && !node.state, "asked with no name, who would be a key to them");
	name->setText("Bob B");
	join->click();
	CHECK(picture_until([&]() { return w.asked().size() == 1; }) && node.self == "Bob B" && !w.may_join() && line->text().isEmpty()
	              && w.asked().first().contains("asking"),
	      "the group was not asked, or that is not shown");
	fzn_test_shot(&w, "group_join_asking");
	node.with([&]() { node.state = FZN_RPC_GROUP_JOIN_LET_IN; });
	CHECK(picture_until([&]() { return w.asked().value(0).contains("let in"); }) && in.isEmpty(), "let in, and not seen by itself");
	node.with([&]() { node.state = 0; });
	CHECK(picture_until([&]() { return in == "Sunday walk"; }) && w.asked().isEmpty() && w.status() == "You are in Sunday walk now.",
	      "in the group, and nobody is told");
	/* ONE WHO SAID THEIR NAME BEFORE is not asked again, and a refusal says why. */
	in.clear();
	node.with([&]() { node.me = "Bob B"; });
	(void)w.look("FZG1:EF");
	CHECK(picture_until([&]() { return w.may_join(); }) && !w.name_wanted(), "a name said before is asked for again");
	join->click();
	CHECK(picture_until([&]() { return w.asked().size() == 1; }) && node.self.isEmpty(), "asked with no name typed: it was not");
	node.with([&]() {
		node.state = FZN_RPC_GROUP_JOIN_REFUSED;
		node.why = "this code lets nobody in any more: ask for a new one";
	});
	CHECK(picture_until([&]() { return w.asked().value(0).contains("lets nobody in any more"); }), "why it was refused is not said");
	fzn_test_shot(&w, "group_join_refused");
	QPushButton *dismiss = button(&w, "Dismiss");
	CHECK(dismiss != nullptr, "a refusal stays for ever");
	if (dismiss)
		dismiss->click();
	CHECK(picture_until([&]() { return w.asked().isEmpty(); }) && in.isEmpty(), "a refusal let go of is a group joined");
	/* ONE STOPPED is no group joined either. */
	node.with([&]() { node.state = FZN_RPC_GROUP_JOIN_ASKING; });
	(void)w.refresh();
	(void)picture_until([&]() { return w.asked().size() == 1; });
	CHECK(w.end(0) && picture_until([&]() { return w.asked().isEmpty(); }) && in.isEmpty(), "one not asked any more is a group joined");
	/* IN IT ALREADY, AND RUN OUT: said, and nothing to press. */
	node.with([&]() { node.looked_state = FZN_RPC_GROUP_JOIN_IN; });
	(void)w.look("FZG1:GH");
	CHECK(picture_until([&]() { return w.about().startsWith("You are in Sunday walk"); }) && !w.may_join(), "one in already is asked to join");
	node.with([&]() { node.looked_state = FZN_RPC_GROUP_JOIN_OVER; });
	(void)begun([&]() { return w.look("FZG1:IJ"); });
	CHECK(picture_until([&]() { return w.about().contains("has run out"); }) && !w.may_join(), "a code run out is offered");
	node.with([&]() { node.old = true; });
	(void)begun([&]() { return w.look("FZG1:KL"); });
	CHECK(picture_until([&]() { return w.status().contains("too old"); }) && !w.may_join(), "a node of before is not said to be one");
}

int main(int argc, char **argv)
{
	qputenv("QT_QPA_PLATFORM", "offscreen");
	QApplication app(argc, argv);
	test_the_code();
	test_the_joining();
	printf("group_code_view_test: %d checks, %d failure(s)\n", checks, failures);
	return failures ? 1 : 0;
}
