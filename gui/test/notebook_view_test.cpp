/* Tests for gui/notebook_view.cpp, headless. sec 439.
 *
 * THE NODE IS REAL AND IN-PROCESS: the widget's ask callback splits the line
 * as a local client's reaches a node and hands it to `fzn_node_notes_local`
 * over `persist/`'s seam in memory, so every verb the widget speaks is the
 * one `node/notes.c` answers. Only `list received` -- an admin verb -- is
 * answered here, from a string the case sets.
 *
 * WHAT IT IS FOR is the three things the widget carries from fuzzypickles:
 * a node that does not answer is said rather than shown as an empty
 * notebook; the un-share warning is on screen before anybody shares; and a
 * refresh keeps the reader's place.
 */

extern "C" {
#include "../../node/notes.h"
#include "../../node/records.h"
#include "../../contact/contact.h"
#include "../../node/test/group_fixture.h"
#include "../../notes/received.h"
#include "../../notes/text.h"
#include "../../notes/test/blob_stub.h"
#include "../../notes/test/chain_stub.h"
#include "../../local/vocabulary.h"
#include "../../local/rpc.h"
#include "../../local/rpc_err.h"
#include "../../wire/cmd.h"
#include "../../wire/status.h"
}

#include "../notebook_view.h"
#include "draft_node.h"
#include "shot.h"
#include "../staged_file.h"
#include "../combo.h"
#include "../menu_exec.h"

#include <QAccessible>
#include <QApplication>
#include <QElapsedTimer>
#include <QScrollArea>
#include <QScrollBar>
#include <QTemporaryDir>
#include <QFile>
#include <QFileDialog>
#include <QDir>
#include <QComboBox>
#include <QLabel>
#include <QLayout>
#include <QDateEdit>
#include <QTimeEdit>
#include <QTimer>
#include <QLineEdit>
#include <QKeyEvent>
#include <QMouseEvent>
#include <QListWidget>
#include <QCheckBox>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QScrollBar>
#include <QTextBlock>
#include <QTextCursor>

#include <stdio.h>
#include <string.h>
#include <unistd.h>


/* A ROW TOGGLED AS ANDROID TOGGLES IT for a screen reader's double tap, sec
 * 1423: through the row's accessible cell. 1 when there was such a cell. */
static bool toggle_row(QAbstractItemView *view, int row)
{
	QAccessibleInterface *iface = QAccessible::queryAccessibleInterface(view);
	QAccessibleTableInterface *table = iface ? iface->tableInterface() : nullptr;
	QAccessibleInterface *cell = table && row < table->rowCount() ? table->cellAt(row, 0) : nullptr;
	QAccessibleActionInterface *act = cell ? cell->actionInterface() : nullptr;

	if (!act || !act->actionNames().contains(QAccessibleActionInterface::toggleAction()))
		return false;
	act->doAction(QAccessibleActionInterface::toggleAction());
	QCoreApplication::processEvents();
	return true;
}

static int failures;
static int checks;

static void check_at(int ok, int line, const char *what)
{
	checks++;
	if (ok)
		return;
	failures++;
	fprintf(stderr, "  FAIL notebook_view_test.cpp:%d: %s\n", line, what);
}

#define CHECK(cond, what) check_at((cond) ? 1 : 0, __LINE__, what)

/* ---- a hash, a toy signer, and randomness --------------------------------- */

static void fnv(const uint8_t *a, size_t a_len, const uint8_t *b, size_t b_len, uint8_t *out,
                size_t out_len)
{
	uint64_t h = 0xcbf29ce484222325ull;
	size_t i;

	for (i = 0; i < a_len; i++) {
		h ^= a[i];
		h *= 0x100000001b3ull;
	}
	for (i = 0; i < b_len; i++) {
		h ^= b[i];
		h *= 0x100000001b3ull;
	}
	for (i = 0; i < out_len; i++) {
		h ^= (uint64_t)i + 0x9e3779b97f4a7c15ull;
		h *= 0x100000001b3ull;
		out[i] = (uint8_t)(h >> 32);
	}
}

static int stub_hash(void *ctx, uint8_t *out, size_t out_len, const uint8_t *in, size_t in_len)
{
	(void)ctx;
	fnv(in, in_len, NULL, 0, out, out_len);
	return 1;
}

static const fzn_hash_ops_t HASH = { stub_hash, NULL };

static uint8_t SELF[FZN_PUBKEY_LEN];

static int toy_sign(void *ctx, uint8_t sig[FZN_SIG_LEN], const uint8_t *msg, size_t msg_len)
{
	fnv((const uint8_t *)ctx, FZN_PUBKEY_LEN, msg, msg_len, sig, FZN_SIG_LEN);
	return 1;
}

static int toy_verify(void *ctx, const uint8_t pubkey[FZN_PUBKEY_LEN], const uint8_t *msg,
                      size_t msg_len, const uint8_t sig[FZN_SIG_LEN])
{
	uint8_t want[FZN_SIG_LEN];

	(void)ctx;
	fnv(pubkey, FZN_PUBKEY_LEN, msg, msg_len, want, sizeof(want));
	return memcmp(want, sig, FZN_SIG_LEN) == 0;
}

static fzn_sign_ops_t SIGN = { toy_verify, toy_sign, SELF };

static uint64_t counter = 11;

static int counter_fill(void *ctx, uint8_t *out, size_t len)
{
	size_t i;

	(void)ctx;
	for (i = 0; i < len; i++)
		out[i] = (uint8_t)((counter * 131u + i * 7u) >> (i % 5u));
	counter++;
	return 1;
}

static const fzn_random_ops_t RNG = { counter_fill, NULL };

static uint64_t clock_ms = 1000;

static uint64_t now_ms(void)
{
	return clock_ms++;
}

/* ---- a persist backend over memory -------------------------------------- */

#define MEM_ROWS 4096u /* a folder past 704 notes, sec 1006 */

struct row {
	int used;
	fzn_persist_slot_t slot;
	int has_subject;
	uint8_t subject[FZN_PUBKEY_LEN];
	uint8_t bytes[FZN_PERSIST_HEAD_LEN + (2u * FZN_PUBKEY_LEN) + FZN_RECORD_MAX_LEN];
	size_t len;
};

static struct row rows[MEM_ROWS];

static struct row *find_row(fzn_persist_slot_t slot, const uint8_t *subject)
{
	size_t i;

	for (i = 0; i < MEM_ROWS; i++)
		if (rows[i].used && rows[i].slot == slot && rows[i].has_subject == (subject != NULL)
		    && (!subject || memcmp(rows[i].subject, subject, FZN_PUBKEY_LEN) == 0))
			return &rows[i];
	return NULL;
}

static int mem_load(void *ctx, fzn_persist_slot_t slot, const uint8_t *subject, uint8_t *out,
                    size_t cap, size_t *len)
{
	struct row *r = find_row(slot, subject);

	(void)ctx;
	if (!r || r->len > cap)
		return 0;
	memcpy(out, r->bytes, r->len);
	*len = r->len;
	return 1;
}

static int mem_save(void *ctx, fzn_persist_slot_t slot, const uint8_t *subject,
                    const uint8_t *bytes, size_t len)
{
	struct row *r = find_row(slot, subject);
	size_t i;

	(void)ctx;
	for (i = 0; !r && i < MEM_ROWS; i++)
		if (!rows[i].used)
			r = &rows[i];
	if (!r || len > sizeof(r->bytes))
		return 0;
	r->used = 1;
	r->slot = slot;
	r->has_subject = subject != NULL;
	if (subject)
		memcpy(r->subject, subject, FZN_PUBKEY_LEN);
	memcpy(r->bytes, bytes, len);
	r->len = len;
	return 1;
}

static int mem_list(void *ctx, fzn_persist_slot_t slot, uint8_t *out, size_t max, size_t *count)
{
	size_t i, n = 0;

	(void)ctx;
	for (i = 0; i < MEM_ROWS; i++)
		if (rows[i].used && rows[i].slot == slot && rows[i].has_subject) {
			if (n == max)
				return 0;
			memcpy(out + (n * FZN_PUBKEY_LEN), rows[i].subject, FZN_PUBKEY_LEN);
			n++;
		}
	*count = n;
	return 1;
}

static int mem_remove(void *ctx, fzn_persist_slot_t slot, const uint8_t *subject)
{
	struct row *r = find_row(slot, subject);

	(void)ctx;
	if (r)
		r->used = 0;
	return 1;
}

static fzn_persist_ops_t OPS = { mem_load, mem_save, mem_list, mem_remove, NULL, NULL, NULL };

/* ---- the node, asked as the widget asks it ------------------------------ */

static fzn_node_notes_t notes;
static int quiet;            /* the node does not answer */
static const char *silent_prefix; /* nor to a line beginning so, or NULL (sec 2029) */
static const char *received; /* the `list received` reply, or NULL for none */
static const char *imported;  /* an `add import` reply in place of the node's, or NULL */
/* And for the page from 256, sec 991, or NULL. */
static const char *imported_next;
/* PAGES OF ONE NOTE EACH, sec 2044: the page from FROM names FROM + 1, 0 once
 * `imported_pages` are read; `imported_stuck` names FROM itself past the first. */
static unsigned long imported_pages;
static int imported_stuck;
static const char *canned_line2, *canned_reply2;
/* A PUT A STEP AT A TIME (sec 1707): its answer when done, asks, and how many. */
static char put_done[260];
static int put_asked_after, puts_stepped;
/* WHAT THE VIEW SAID WHEN ITS SECOND PAGE WAS ASKED FOR (sec 1705). */
static QWidget *importing_view;
static QString said_between;
/* A reply in place of the node's to one line exactly, or NULL (sec 987). */
static const char *canned_line, *canned_reply;
static unsigned asked;
/* `list note` asked, and the stamp `get notes` answers when a case sets one. */
static unsigned list_asks;
static uint64_t test_stamp;

static uint64_t stamp_of_test(void *ctx)
{
	(void)ctx;
	return test_stamp;
}

/* 32 bytes as 64 hex, as the node writes a key. */
static void hex64(const uint8_t *b, char out[65])
{
	for (size_t k = 0; k < 32u; k++)
		snprintf(out + 2u * k, 3, "%02x", b[k]);
}

/* `list contact`, as admin answers it, from the contacts in the store -- a
 * contact named `gone` marked suspended, as the roster would mark one
 * removed on another member (sec 489). */
static size_t list_contacts(char *reply, size_t cap)
{
	static fzn_contact_t all[FZN_CONTACTS_MAX];
	size_t count = 0, i, used;
	int n;

	if (fzn_contact_list(&OPS, all, FZN_CONTACTS_MAX, &count) != FZN_CONTACT_OK)
		return 0;
	n = snprintf(reply, cap, "ok %zu 0", count);
	used = n > 0 ? (size_t)n : 0u;
	for (i = 0; i < count && used < cap; i++) {
		char key[65];

		hex64(all[i].key, key);
		n = snprintf(reply + used, cap - used, " %s,%s%s", all[i].name, key,
		             strcmp(all[i].name, "gone") ? "" : ",suspended");
		used += n > 0 ? (size_t)n : 0u;
	}
	if (used + 1u < cap)
		reply[used++] = '\n';
	return used;
}

/* `list group`, as admin answers it. */
static size_t list_groups(char *reply, size_t cap)
{
	static uint8_t ids[FZN_GROUPS_HELD_MAX][FZN_GROUP_ID_LEN];
	static fzn_group_t held;
	size_t count = 0, i, used, name_len = 0;
	char name[FZN_CONTACT_NAME_MAX + 1u];
	int n;

	if (fzn_group_log_list(&OPS, ids, FZN_GROUPS_HELD_MAX, &count) != FZN_GROUP_LOG_OK)
		return 0;
	n = snprintf(reply, cap, "ok %zu 0", count);
	used = n > 0 ? (size_t)n : 0u;
	for (i = 0; i < count && used < cap; i++) {
		if (fzn_group_log_get(&OPS, ids[i], &held) != FZN_GROUP_LOG_OK
		    || fzn_node_group_name(&OPS, ids[i], name, &name_len) != FZN_CONTACT_OK)
			continue;
		char id[65];

		hex64(ids[i], id);
		n = snprintf(reply + used, cap - used, " %s,%zu,%s,0", name, held.n_members, id);
		used += n > 0 ? (size_t)n : 0u;
	}
	if (used + 1u < cap)
		reply[used++] = '\n';
	return used;
}

/* THE NODE IN BINARY, sec 1201, as the daemon answers on its socket: a
 * notes message by fzn_node_notes_binary, its answers framed; any other
 * refused MALFORMED, which the client takes as a node reading no binary for
 * it and asks the verbs. */
struct framing {
	uint8_t *reply;
	size_t cap, used;
};

static int frame_one(void *ctx, const uint8_t *msg, size_t len)
{
	struct framing *f = (struct framing *)ctx;

	if (f->used + 2u + len > f->cap)
		return 0;
	f->reply[f->used] = (uint8_t)(len >> 8);
	f->reply[f->used + 1u] = (uint8_t)len;
	memcpy(f->reply + f->used + 2u, msg, len);
	f->used += 2u + len;
	return 1;
}

static int binary_asked;

/* Bytes looked for in what is asked in binary, and how often they were met. */
static QByteArray sought;
static int sought_met;

static int node_binary(void *ctx, const uint8_t *msg, size_t len, uint8_t *reply, size_t cap, size_t *reply_len)
{
	struct framing f = { reply, cap, 0 };

	(void)ctx;
	binary_asked++;
	if (!sought.isEmpty() && QByteArray(reinterpret_cast<const char *>(msg), (int)len).contains(sought))
		sought_met++;
	if (len && msg[0] == FZN_CMD_NOTES)
		(void)fzn_node_notes_binary(&notes, FZN_ORIGIN_SAME_USER, msg, len, frame_one, &f);
	else {
		uint8_t s[FZN_STATUS_LEN_MAX];

		(void)frame_one(&f, s, fzn_status_write(s, sizeof(s), FZN_STATUS_MALFORMED, "not here"));
	}
	*reply_len = f.used;
	return FZN_RPC_OK;
}

static int get_note_asked, items_asked, history_asked, writes_asked, marks_asked;
/* THE LAST `set note` ASKED, as asked (sec 2011). */
static char last_set[1024];
/* HOW MANY OF THEM SAID NO VERSION SEEN. */
static int sets_unseen;

/* What a staged pick held when the node read it (sec 1532). */
static char staged_read[64];

static void read_staged(const char *path)
{
	FILE *f = fopen(path, "rb");
	size_t n = 0;

	staged_read[0] = '\0';
	if (f) {
		n = fread(staged_read, 1, sizeof staged_read - 1, f);
		staged_read[n] = '\0';
		fclose(f);
	}
}

/* LONG WORK'S END, waited for (sec 1710): the event loop spun until the
 * view is idle, 30 s at most; what began it passed through. */
static bool settled(fzn_notebook_view &v, bool begun)
{
	QElapsedTimer t;

	t.start();
	while (v.working() && t.elapsed() < 30000)
		QCoreApplication::processEvents(QEventLoop::WaitForMoreEvents, 50);
	return begun;
}

/* A NOTE WHOSE READ IS REFUSED, by its id: `get note ID` alone (sec 2036). */
static QString refused_note;

static size_t node_ask(void *ctx, const char *line, char *reply, size_t cap)
{
	fzn_request_t request;
	size_t n;

	(void)ctx;
	if ((n = draft_answer(line, reply, cap)) != 0)
		return n;
	asked++;
	if (!refused_note.isEmpty() && QString::fromUtf8(line) == QStringLiteral("get note ") + refused_note)
		return (size_t)snprintf(reply, cap, "error the store could not be read\n");
	/* A PAGE PAST THE FIRST of a folder written out (sec 1657): what the
	 * view said between pages. */
	if (importing_view && !strncmp(line, "get note ", 9) && strstr(line, " vcf ")) {
		const char *after = strstr(line, " vcf ") + 5;
		if (*after >= '1' && *after <= '9')
			said_between = static_cast<fzn_notebook_view *>(importing_view)->status();
	}
	if (!strncmp(line, "get note ", 9u))
		get_note_asked++;
	if (!strncmp(line, "set mail ", 9u))
		marks_asked++;
	if (!strncmp(line, "get ", 4u) && strstr(line, " items"))
		items_asked++;
	if (!strncmp(line, "list history ", 13u))
		history_asked++;
	if (!strncmp(line, "add note ", 9u) || !strncmp(line, "add folder ", 11u) || !strncmp(line, "add list ", 9u)
	    || !strncmp(line, "add item ", 9u) || !strncmp(line, "remove item ", 12u)
	    || !strncmp(line, "set note ", 9u) || !strcmp(line, "remove note trash")
	    || !strncmp(line, "add share ", 10u) || !strncmp(line, "remove share ", 13u)
	    || !strncmp(line, "add attachment ", 15u))
		writes_asked++;
	if (!strncmp(line, "set note ", 9u)) {
		snprintf(last_set, sizeof(last_set), "%s", line);
		sets_unseen += strstr(line, " seen ") == NULL;
	}
	if (!strncmp(line, "list note ", 10u))
		list_asks++;
	if (quiet)
		return 0;
	/* ONE READ UNANSWERED, the rest answered (sec 2029): what a poll meets
	 * when a node is slow to one ask. */
	if (silent_prefix && !strncmp(line, silent_prefix, strlen(silent_prefix)))
		return 0;
	if (imported_pages && !strncmp(line, "add import ", 11u)) {
		const char *from_at = strchr(line + 11u, ' ');
		unsigned long from = from_at && from_at[1] >= '0' && from_at[1] <= '9' ? strtoul(from_at + 1, NULL, 10) : 0ul;
		unsigned long next = from + 1u >= imported_pages ? 0ul : from + 1u;

		if (imported_stuck && from)
			next = from;
		return (size_t)snprintf(reply, cap, "ok 1 0 0 0 0 0 0 %lu\n", next);
	}
	if (imported_next && !strncmp(line, "add import ", 11u) && strstr(line, " 256 /")) {
		if (importing_view)
			said_between = static_cast<fzn_notebook_view *>(importing_view)->status();
		return (size_t)snprintf(reply, cap, "%s\n", imported_next);
	}
	if (imported && !strncmp(line, "add import ", 11u))
		return (size_t)snprintf(reply, cap, "%s\n", imported);
	if (canned_line && !strcmp(line, canned_line))
		return (size_t)snprintf(reply, cap, "%s\n", canned_reply);
	/* A SECOND CANNED ANSWER, for a call that asks two things -- a save a
	 * part a request asks the file's status first (sec 1706). */
	if (canned_line2 && !strcmp(line, canned_line2))
		return (size_t)snprintf(reply, cap, "%s\n", canned_reply2);
	/* A PUT A STEP AT A TIME (sec 1707): the canned put's answer given
	 * once it is asked after, running first; a staged copy read as begun. */
	if (!strncmp(line, "add put ", 8) && canned_reply
	    && ((canned_line && !strcmp(line + 8, canned_line + 9)) || strstr(line, "/attach-"))) {
		if (strstr(line, "/attach-"))
			read_staged(line + 8);
		snprintf(put_done, sizeof(put_done), "ok done %s", canned_reply + 3);
		put_asked_after = 0;
		puts_stepped++;
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	if (!strcmp(line, "get put") && put_done[0]) {
		if (put_asked_after++ == 0)
			return (size_t)snprintf(reply, cap, "ok running 3 10 x\n");
		if (importing_view)
			said_between = static_cast<fzn_notebook_view *>(importing_view)->status();
		return (size_t)snprintf(reply, cap, "%s\n", put_done);
	}
	/* A PHONE'S PICKED FILE, staged (sec 1532): the copy read, put. */
	if (!strncmp(line, "put file ", 9) && strstr(line, "/attach-") && canned_reply) {
		read_staged(line + 9);
		return (size_t)snprintf(reply, cap, "%s\n", canned_reply);
	}
	if (!strcmp(line, "list received"))
		return (size_t)snprintf(reply, cap, "%s\n", received ? received : "ok 0");
	/* BARE OR FROM THE FIRST PAGE: the view's own asks gave no FROM, the
	 * typed client's give 0 (sec 1198); every row fits one page here. */
	if (!strcmp(line, "list contact") || !strcmp(line, "list contact 0"))
		return list_contacts(reply, cap);
	if (!strcmp(line, "list group") || !strcmp(line, "list group 0"))
		return list_groups(reply, cap);
	memset(&request, 0, sizeof(request));
	if (!fzn_vocabulary_split((const uint8_t *)line, strlen(line), &request))
		return (size_t)snprintf(reply, cap, "malformed\n");
	n = fzn_node_notes_local(&notes, FZN_ORIGIN_SAME_USER, &request, reply, cap);
	return n ? n : (size_t)snprintf(reply, cap, "unsupported\n");
}

static void setup(void)
{
	memset(rows, 0, sizeof(rows));
	CHECK(fzn_node_notes_init(&notes, &OPS, &HASH, &SIGN, &RNG, SELF, NULL, 0u, NULL, 0u,
	                          now_ms)
	              == FZN_NOTES_OK,
	      "fixture: the node's notes open");
	/* A PAGE ENDS BY ITS COUNT here, not by the suite's load (sec 2013). */
	notes.import_ms = 600000u;
	notes.seal = blob_stub_seal;
	notes.open = blob_stub_open;
	notes.chain = chain_stub_chain;
	quiet = 0;
	silent_prefix = NULL;
	received = NULL;
}

static int index_of(const QStringList &ids, const QString &id)
{
	return ids.indexOf(id);
}

/* ---- cases --------------------------------------------------------------- */

/* EVERY CHOOSER THE HOST'S TO SHOW, sec 1357: the notebook's five combos
 * are the hooked kind, so a host that keeps a second window off an Android
 * phone under TalkBack reaches each. */
static void test_every_chooser_is_the_hooked_kind(void)
{
	setup();
	{
		fzn_notebook_view w(node_ask, nullptr);
		int combos = 0, hooked = 0;

		for (QComboBox *c : w.findChildren<QComboBox *>()) {
			combos++;
			if (dynamic_cast<fzn_combo_box *>(c))
				hooked++;
		}
		CHECK(combos >= 5 && hooked == combos, "a chooser of the notebook is not the hooked kind");
		/* AND A FIELD ROW's KIND, made only once an item opens as rows
		 * (sec 1634): the check above, with none open, could not see it. */
		combos = hooked = 0;
		if (w.new_person(QStringLiteral("Grace Hopper")))
			w.findChild<QPushButton *>(QStringLiteral("add_field"))->click();
		for (QComboBox *c : w.findChildren<QComboBox *>(QStringLiteral("field_kind"))) {
			combos++;
			if (dynamic_cast<fzn_combo_box *>(c))
				hooked++;
		}
		CHECK(combos == 1 && hooked == 1, "a field row's kind is not the hooked kind");
	}
}

static void test_an_empty_notebook_and_a_silent_node_read_differently(void)
{
	setup();
	{
		fzn_notebook_view w(node_ask, nullptr);

		CHECK(w.list()->count() == 0 && w.status().contains(QStringLiteral("Nothing here")),
		      "an empty notebook says there is nothing here");
		quiet = 1;
		w.refresh();
		CHECK(w.status().contains(QStringLiteral("did not answer")),
		      "a node that does not answer says so, rather than showing an empty notebook");
		CHECK(!w.status().contains(QStringLiteral("Nothing here")),
		      "and the two never share words");
	}
}

/* NOTES ONLY GIVEN, NONE OF ONE'S OWN (fuzzypickles' group week): the
 * empty own tree says where the shared ones are, and the list of trees
 * says it holds them. */
static void test_shared_notes_are_said_where_none_are_ones_own(void)
{
	setup();
	received = "ok 1 carol,127.0.0.1,7000";
	{
		fzn_notebook_view w(node_ask, nullptr);

		CHECK(w.list()->count() == 0
		              && w.status().contains(QStringLiteral("shared with you are in the list above"))
		              && !w.status().contains(QStringLiteral("Nothing here")),
		      "an own tree empty beside a shared one said nothing of where the shared notes are");
		CHECK(!w.tree_choices().isEmpty()
		              && w.tree_choices().first() == QStringLiteral("My notes (and 1 shared with you)"),
		      "the list of trees did not say it holds more than this user's own");
	}
	received = NULL;
}

static void test_notes_are_made_saved_and_read_back(void)
{
	QString folder, note;
	QStringList ids;

	setup();
	fzn_notebook_view w(node_ask, nullptr);
	QStringList log;

	w.set_log([&log](const QString &l) { log << l; });
	CHECK(w.new_folder(QStringLiteral("Recipes")), "a folder is made");
	CHECK(w.list()->count() == 1 && w.list()->item(0)->text() == QStringLiteral("Recipes/"),
	      "and listed as a folder");
	CHECK(w.list()->wordWrap(), "a long title does not wrap (sec 1650)");
	/* ONE TAP ENTERS IT, sec 1651, and the double click's activation
	 * after it is no second act. */
	Q_EMIT w.list()->itemClicked(w.list()->item(0));
	CHECK(w.list()->count() == 0 && w.ascend() && w.list()->count() == 1, "a tap did not enter the folder");
	folder = w.listed_ids().value(0);
	/* A SCREEN READER ENTERS IT, sec 1423: its double tap only selects, and
	 * enters a folder as activation does. Then back out, for what follows. */
	CHECK(toggle_row(w.list(), 0) && w.location() == QStringLiteral("Recipes"),
	      "a folder toggled as a screen reader toggles it was not entered");
	CHECK(w.ascend(), "out of the folder entered by a screen reader");
	CHECK(w.descend(folder, QStringLiteral("Recipes")) && w.location() == QStringLiteral("Recipes"),
	      "the folder opens, and the location says where");
	CHECK(w.status().contains(QStringLiteral("Nothing here")), "an empty folder says so");
	CHECK(w.new_note(QStringLiteral("Bread")) && w.title_text() == QStringLiteral("Bread"),
	      "a note is made in it and opened");
	note = w.open_id();
	CHECK(w.editable(), "this user's own note can be edited");
	/* SAVED THROUGH A FILE: newlines, and more than one request line. */
	{
		QString text = QStringLiteral("flour, water, salt\n");
		int i;

		for (i = 0; i < 40; i++)
			text += QStringLiteral("knead and wait, line %1\n").arg(i);
		w.findChild<QPlainTextEdit *>()->setPlainText(text);
		CHECK(w.save(), "a text of several lines, past one request line, is saved");
		w.findChild<QPlainTextEdit *>()->clear();
		CHECK(w.open_afresh(note) && w.body_text() == text, "and reads back whole");
		/* AND IN ONE BINARY REQUEST, sec 1201: no `get note` asked, the
		 * same title and text on screen. */
		w.answer_binary(node_binary, nullptr);
		w.findChild<QPlainTextEdit *>()->clear();
		get_note_asked = 0;
		binary_asked = 0;
		CHECK(w.open_afresh(note) && w.body_text() == text && w.title_text() == QStringLiteral("Bread")
		              && !get_note_asked && binary_asked > 0,
		      "the open note was not read in binary, or `get note` was still asked");
		w.answer_binary(nullptr, nullptr);
	}
	CHECK(w.ascend() && w.location() == QStringLiteral("/"), "back up to the top");
	CHECK(!w.ascend(), "and no further");
	CHECK(log.contains(QStringLiteral("Saved.")), "the log is told what was saved");
	ids = w.listed_ids();
	CHECK(index_of(ids, folder) == 0 && index_of(ids, note) < 0,
	      "the top lists the folder and not the note inside it");
	fzn_test_shot(&w, "notebook_view");
}

/* AN ADDRESS-BOOK ENTRY, sec 1624: made in a folder with its name, its
 * fields edited as lines `KIND (TYPE) *: VALUE` and saved as the entry's
 * fields, read back the same -- in binary too -- and a line that is no field
 * refused by its number, nothing dropped. */
static void test_an_address_book_entry_is_edited_as_lines(void)
{
	const QString lines = QStringLiteral("email (work) *: anna@example.org\nphone (cell): +46 70 555 0100\n"
	                                     "note: met in Umeå\\nsecond line\naddress (home): ;;Storgatan 1;Stockholm;;;");
	QString folder, entry;
	QStringList log;

	setup();
	fzn_notebook_view w(node_ask, nullptr);

	w.set_log([&log](const QString &l) { log << l; });
	CHECK(w.new_folder(QStringLiteral("People")), "fixture: a folder");
	folder = w.listed_ids().value(0);
	CHECK(w.descend(folder, QStringLiteral("People")), "fixture: in it");
	CHECK(w.new_person(QStringLiteral("Anna Svensson")) && w.title_text() == QStringLiteral("Anna Svensson")
	              && w.body_text().isEmpty() && w.editable(),
	      "an entry is made with its name and no fields, and opened to edit");
	entry = w.open_id();
	w.findChild<QPlainTextEdit *>()->setPlainText(lines);
	CHECK(w.save(), "its fields are saved");
	w.findChild<QPlainTextEdit *>()->clear();
	CHECK(w.open_afresh(entry) && w.body_text() == lines, "and read back as the same lines");
	w.answer_binary(node_binary, nullptr);
	w.findChild<QPlainTextEdit *>()->clear();
	CHECK(w.open_afresh(entry) && w.body_text() == lines, "in binary too");
	w.answer_binary(nullptr, nullptr);
	w.findChild<QPlainTextEdit *>()->setPlainText(QStringLiteral("email: a@b.c\nnot a field at all"));
	CHECK(!w.save() && w.status().contains(QStringLiteral("line 2")), "a line that is no field stops the save, named");
	w.findChild<QPlainTextEdit *>()->setPlainText(QStringLiteral("colour: blue"));
	CHECK(!w.save() && w.status().contains(QStringLiteral("not a kind of field")), "nor is a kind there is not");
	w.findChild<QPlainTextEdit *>()->clear();
	CHECK(w.open_afresh(entry) && w.body_text() == lines, "and the entry is as it was saved");
}

/* A CALENDAR EVENT, sec 1628: made on today's date, its fields edited as
 * lines as an entry's are, and one with no start refused by the node. */
static void test_an_event_is_made_and_edited_as_lines(void)
{
	const QString lines = QStringLiteral("start (Europe/Stockholm): 20250310T090000\nlocation: Room 4\n"
	                                     "rule: FREQ=WEEKLY;BYDAY=MO");
	QString entry;

	setup();
	fzn_notebook_view w(node_ask, nullptr);

	CHECK(w.new_event(QStringLiteral("Planning")) && w.title_text() == QStringLiteral("Planning")
	              && w.body_text().startsWith(QStringLiteral("start: ")) && w.editable(),
	      "an event is made on a day and opened to edit");
	entry = w.open_id();
	w.findChild<QPlainTextEdit *>()->setPlainText(lines);
	CHECK(w.save(), "its start, place and rule are saved");
	w.findChild<QPlainTextEdit *>()->clear();
	CHECK(w.open_afresh(entry) && w.body_text() == lines, "and read back as the same lines");
	w.findChild<QPlainTextEdit *>()->setPlainText(QStringLiteral("location: nowhere"));
	CHECK(!w.save(), "an event with no start is not saved");
	w.findChild<QPlainTextEdit *>()->clear();
	CHECK(w.open_afresh(entry) && w.body_text() == lines, "and the event is as it was");
	/* ON A DAY CHOSEN, sec 1682: the calendar's New event on this day. */
	CHECK(w.new_event(QStringLiteral("Party"), QDate(2030, 3, 9)) && w.title_text() == QStringLiteral("Party"),
	      "an event made on a day chosen");
	entry = w.open_id();
	w.findChild<QPlainTextEdit *>()->clear();
	CHECK(w.open_afresh(entry) && w.body_text() == QStringLiteral("start: 20300309"), "and saved on that day, all day");
	CHECK(!w.new_event(QStringLiteral("Nothing"), QDate()), "an event on no day is not made");
	/* ITS NAME IS WHAT IS WRITTEN NEXT, sec 2195. */
	{
		auto *title = w.findChild<QLineEdit *>(QStringLiteral("note_title"));

		w.show();
		w.activateWindow();
		w.findChild<QListWidget *>()->setFocus();
		CHECK(w.new_event(QStringLiteral("Untitled event"), QDate(2030, 3, 10)) && w.focusWidget() == title
		              && title->selectedText() == QStringLiteral("Untitled event"),
		      "an event made on a day was not left with its name to be written over");
		CHECK(!title->placeholderText().isEmpty(), "an empty title does not say what it is");
	}
}

/* A TASK, sec 1629: made with no fields, a due day and a priority saved as
 * lines and read back. */
static void test_a_task_is_made_and_edited_as_lines(void)
{
	const QString lines = QStringLiteral("due: 20250415\npriority: 1\ndescription: the forms");
	QString entry;

	setup();
	fzn_notebook_view w(node_ask, nullptr);

	CHECK(w.new_task(QStringLiteral("Taxes")) && w.title_text() == QStringLiteral("Taxes") && w.body_text().isEmpty()
	              && w.editable(),
	      "a task is made with no fields and opened to edit");
	entry = w.open_id();
	w.findChild<QPlainTextEdit *>()->setPlainText(lines);
	CHECK(w.save(), "its due day, priority and words are saved");
	w.findChild<QPlainTextEdit *>()->clear();
	CHECK(w.open_afresh(entry) && w.body_text() == lines, "and read back as the same lines");
}

/* AN ITEM's FIELDS AS ROWS, sec 1634: a field added by its kind's name,
 * saved, read back as a row; the lines a click away and back; a refresh
 * leaving a row added and not yet given a value alone. */
static QList<QWidget *> field_rows(fzn_notebook_view &w)
{
	return w.findChild<QWidget *>(QStringLiteral("item_fields"))
	        ->findChildren<QWidget *>(QStringLiteral("field_row"), Qt::FindDirectChildrenOnly);
}

static void test_an_entry_is_edited_as_rows(void)
{
	QList<QWidget *> rows;
	QString entry;
	QComboBox *kind;

	setup();
	fzn_notebook_view w(node_ask, nullptr);

	CHECK(w.new_person(QStringLiteral("Grace Hopper")) && field_rows(w).isEmpty()
	              && !w.findChild<QPlainTextEdit *>()->isVisibleTo(&w)
	              && w.findChild<QWidget *>(QStringLiteral("item_fields"))->isVisibleTo(&w),
	      "a new entry opens as rows, none yet, the lines hidden");
	entry = w.open_id();
	w.findChild<QPushButton *>(QStringLiteral("add_field"))->click();
	rows = field_rows(w);
	CHECK(rows.size() == 1 && w.body_text().isEmpty(), "Add field adds a row, not yet a field without a value");
	kind = rows.size() == 1 ? rows[0]->findChild<QComboBox *>(QStringLiteral("field_kind")) : nullptr;
	CHECK(kind && kind->findText(QStringLiteral("email")) >= 0 && kind->findText(QStringLiteral("summary")) < 0,
	      "its kinds are the address book's");
	w.refresh();
	CHECK(field_rows(w).size() == 1, "a refresh leaves the row being filled in alone");
	if (kind) {
		kind->setCurrentIndex(kind->findText(QStringLiteral("email")));
		rows[0]->findChild<QLineEdit *>(QStringLiteral("field_type"))->setText(QStringLiteral("work"));
		rows[0]->findChild<QCheckBox *>(QStringLiteral("field_preferred"))->setChecked(true);
		rows[0]->findChild<QLineEdit *>(QStringLiteral("field_value"))->setText(QStringLiteral("grace@example.org"));
		Q_EMIT rows[0]->findChild<QLineEdit *>(QStringLiteral("field_value"))->textEdited(QStringLiteral("grace@example.org"));
	}
	CHECK(w.body_text() == QStringLiteral("email (work) *: grace@example.org"), "the row written as its line");
	CHECK(w.save(), "and saved");
	w.findChild<QPlainTextEdit *>()->clear();
	CHECK(w.open_afresh(entry) && (rows = field_rows(w)).size() == 1
	              && rows[0]->findChild<QComboBox *>(QStringLiteral("field_kind"))->currentText() == QStringLiteral("email")
	              && rows[0]->findChild<QLineEdit *>(QStringLiteral("field_value"))->text()
	                         == QStringLiteral("grace@example.org")
	              && rows[0]->findChild<QCheckBox *>(QStringLiteral("field_preferred"))->isChecked()
	              && rows[0]->findChild<QCheckBox *>(QStringLiteral("field_preferred"))->isVisibleTo(&w)
	              && rows[0]->findChild<QLineEdit *>(QStringLiteral("field_type"))->isVisibleTo(&w),
	      "read back as the same row");
	w.findChild<QPushButton *>(QStringLiteral("as_lines"))->click();
	CHECK(w.findChild<QPlainTextEdit *>()->isVisibleTo(&w)
	              && !w.findChild<QWidget *>(QStringLiteral("item_fields"))->isVisibleTo(&w),
	      "Edit as lines shows the lines");
	w.findChild<QPlainTextEdit *>()->setPlainText(QStringLiteral("email: grace@example.org\nphone: 555"));
	w.findChild<QPushButton *>(QStringLiteral("as_lines"))->click();
	CHECK(field_rows(w).size() == 2, "and back, the rows are what the lines now say");
	rows = field_rows(w);
	if (rows.size() == 2)
		rows[1]->findChild<QPushButton *>(QStringLiteral("field_remove"))->click();
	CHECK(field_rows(w).size() == 1 && w.body_text() == QStringLiteral("email: grace@example.org"),
	      "Remove takes the row and its line");
	w.findChild<QPushButton *>(QStringLiteral("as_lines"))->click();
	w.findChild<QPlainTextEdit *>()->setPlainText(QStringLiteral("#40: a newer host's"));
	w.findChild<QPushButton *>(QStringLiteral("as_lines"))->click();
	rows = field_rows(w);
	CHECK(rows.size() == 1 && rows[0]->findChild<QComboBox *>(QStringLiteral("field_kind"))->currentText()
	                                  == QStringLiteral("#40"),
	      "a kind this build does not name is a row of its own number");
	if (rows.size() == 1) {
		rows[0]->findChild<QLineEdit *>(QStringLiteral("field_value"))->setText(QStringLiteral("kept"));
		Q_EMIT rows[0]->findChild<QLineEdit *>(QStringLiteral("field_value"))->textEdited(QStringLiteral("kept"));
	}
	CHECK(w.body_text() == QStringLiteral("#40: kept"), "and an edit of it keeps its kind");
}

/* AN ENTRY'S FIELDS AS A NEWCOMER MEETS THEM (fuzzypickles' walk): a row
 * added and still empty kept across a host's polls, once the entry holds
 * fields and is saved; a date shown is a date held; a value the choosers of
 * one kind wrote not carried as typed into another; Save said where the
 * person looks, and kept there over a poll; a new note's title given the
 * focus, not left on the button. */
static void test_an_entrys_fields_as_a_newcomer_meets_them(void)
{
	QList<QWidget *> rows;
	QComboBox *kind;

	setup();
	fzn_notebook_view w(node_ask, nullptr);

	/* AN ENTRY WITH A FIELD, SAVED, a row added to it and left empty. */
	CHECK(w.new_person(QStringLiteral("Ada")), "fixture: an entry");
	w.findChild<QPushButton *>(QStringLiteral("add_field"))->click();
	rows = field_rows(w);
	if (rows.size() == 1) {
		QLineEdit *value = rows[0]->findChild<QLineEdit *>(QStringLiteral("field_value"));

		kind = rows[0]->findChild<QComboBox *>(QStringLiteral("field_kind"));
		kind->setCurrentIndex(kind->findText(QStringLiteral("email")));
		value->setText(QStringLiteral("ada@example.org"));
		Q_EMIT value->textEdited(QStringLiteral("ada@example.org"));
	}
	CHECK(w.save(), "fixture: saved");
	CHECK(w.status() == QStringLiteral("Saved."), "Save said nothing where the person looks");
	w.refresh();
	w.refresh();
	CHECK(w.status() == QStringLiteral("Saved."), "a poll wrote over Saved.");
	w.findChild<QPushButton *>(QStringLiteral("add_field"))->click();
	rows = field_rows(w);
	CHECK(rows.size() == 2 && rows[1]->findChild<QLineEdit *>(QStringLiteral("field_value"))->text().isEmpty(),
	      "fixture: an empty row added");
	if (rows.size() == 2) {
		kind = rows[1]->findChild<QComboBox *>(QStringLiteral("field_kind"));
		kind->setCurrentIndex(kind->findText(QStringLiteral("phone")));
	}
	w.refresh();
	w.refresh();
	rows = field_rows(w);
	CHECK(rows.size() == 2
	              && rows[1]->findChild<QComboBox *>(QStringLiteral("field_kind"))->currentText() == QStringLiteral("phone"),
	      "a row added and still empty is gone after a poll, or its kind with it");
	/* A BIRTHDAY CHOSEN for that row: the day shown is the day held. */
	if (rows.size() == 2) {
		kind = rows[1]->findChild<QComboBox *>(QStringLiteral("field_kind"));
		kind->setCurrentIndex(kind->findText(QStringLiteral("birthday")));
	}
	CHECK(rows.size() == 2 && w.body_text().contains(QStringLiteral("\nbirthday: ")),
	      "a birthday chosen shows a day it does not hold");

	CHECK(w.new_event(QStringLiteral("Dentist")) && (rows = field_rows(w)).size() == 1, "fixture: an event, its start");
	CHECK(w.save(), "fixture: saved");
	w.findChild<QPushButton *>(QStringLiteral("add_field"))->click();
	CHECK(field_rows(w).size() == 2, "fixture: a row added");
	CHECK(w.body_text().count(QStringLiteral("start: ")) == 2,
	      "a row added as a start shows a date the event does not hold");
	rows = field_rows(w);
	kind = rows.size() == 2 ? rows[1]->findChild<QComboBox *>(QStringLiteral("field_kind")) : nullptr;
	if (kind)
		kind->setCurrentIndex(kind->findText(QStringLiteral("end")));
	{
		QDateEdit *date = rows.size() == 2 ? rows[1]->findChild<QDateEdit *>(QStringLiteral("field_date")) : nullptr;

		CHECK(kind && date && date->isVisibleTo(&w)
		              && w.body_text().contains(QStringLiteral("\nend: %1").arg(date->date().toString(QStringLiteral("yyyyMMdd")))),
		      "a new end shows a date it does not hold");
	}
	/* AN ALL-DAY START MADE AN ALARM: the day is no reminder. */
	rows = field_rows(w);
	kind = rows.size() == 2 ? rows[0]->findChild<QComboBox *>(QStringLiteral("field_kind")) : nullptr;
	if (kind)
		kind->setCurrentIndex(kind->findText(QStringLiteral("alarm")));
	{
		QComboBox *remind = kind ? rows[0]->findChild<QComboBox *>(QStringLiteral("field_remind")) : nullptr;
		QLineEdit *value = kind ? rows[0]->findChild<QLineEdit *>(QStringLiteral("field_value")) : nullptr;

		CHECK(remind && value && remind->currentText() == QStringLiteral("When?") && value->text().isEmpty()
		              && !value->isVisibleTo(&w),
		      "a day the date chooser wrote was carried into an alarm as Other, typed");
	}
	/* A VALUE TYPED is the person's, and moves with the row. */
	rows = field_rows(w);
	kind = rows.size() == 2 ? rows[0]->findChild<QComboBox *>(QStringLiteral("field_kind")) : nullptr;
	if (kind) {
		QLineEdit *value = rows[0]->findChild<QLineEdit *>(QStringLiteral("field_value"));

		kind->setCurrentIndex(kind->findText(QStringLiteral("location")));
		value->setText(QStringLiteral("Room 4"));
		Q_EMIT value->textEdited(QStringLiteral("Room 4"));
		kind->setCurrentIndex(kind->findText(QStringLiteral("url")));
		CHECK(value->text() == QStringLiteral("Room 4"), "a value typed was lost when its kind changed");
	}
	/* NEW NOTE: the title takes the focus, its placeholder chosen to type over. */
	{
		QPushButton *made = nullptr;

		for (QPushButton *b : w.findChildren<QPushButton *>())
			if (b->text() == QStringLiteral("New note"))
				made = b;
		/* AN EVENT ON NO DAY IS NOT LEFT, and says what it lacks. */
		const QString event = w.open_id();
		w.show();
		w.activateWindow();
		if (made)
			made->click();
		CHECK(w.status().contains(QStringLiteral("an event needs a start")) && w.open_id() == event,
		      "an event with no start is refused without saying so");
		w.findChild<QPlainTextEdit *>()->setPlainText(QStringLiteral("start: 20260911"));
		if (made) {
			made->setFocus();
			made->click();
		}
		QLineEdit *title = w.findChild<QLineEdit *>(QStringLiteral("note_title"));
		CHECK(made && title && w.focusWidget() == title && title->selectedText() == title->text(),
		      "New note left the focus on the button");
		w.hide();
	}
}

/* A TIME CHOSEN, sec 1671: an event's start row offers a date, a time and
 * All day in place of its value, and writes the value as iCalendar does;
 * a `Z` is kept; a list, a rule and a value that is no time stay typed. */
static void test_an_events_times_are_chosen(void)
{
	QList<QWidget *> rows;
	QDateEdit *date;
	QTimeEdit *time;
	QCheckBox *all_day;
	QLineEdit *value;
	QString made;

	setup();
	fzn_notebook_view w(node_ask, nullptr);

	CHECK(w.new_event(QStringLiteral("Planning")) && (rows = field_rows(w)).size() == 1, "fixture: an event, its start");
	if (rows.size() != 1)
		return;
	date = rows[0]->findChild<QDateEdit *>(QStringLiteral("field_date"));
	time = rows[0]->findChild<QTimeEdit *>(QStringLiteral("field_time"));
	all_day = rows[0]->findChild<QCheckBox *>(QStringLiteral("field_all_day"));
	value = rows[0]->findChild<QLineEdit *>(QStringLiteral("field_value"));
	CHECK(date && time && all_day && value, "fixture: the row's choosers");
	if (!date || !time || !all_day || !value)
		return;
	CHECK(!date->calendarPopup(), "the date opens no popup window (sec 1357)");
	made = date->date().toString(QStringLiteral("yyyyMMdd"));
	CHECK(date->isVisibleTo(&w) && w.body_text() == QStringLiteral("start: %1").arg(made) && all_day->isChecked()
	              && !time->isVisibleTo(&w) && !value->isVisibleTo(&w),
	      "a new event's start offers its day, all day, no time and no value to type");
	all_day->setChecked(false);
	CHECK(time->isVisibleTo(&w) && w.body_text() == QStringLiteral("start: %1T090000").arg(made),
	      "not all day: a time offered, written as the day at 09:00");
	date->setDate(QDate(2025, 3, 10));
	time->setTime(QTime(14, 30));
	CHECK(w.body_text() == QStringLiteral("start: 20250310T143000"), "a date and time chosen written as iCalendar's");
	CHECK(w.save(), "and saved");
	w.findChild<QPushButton *>(QStringLiteral("as_lines"))->click();
	w.findChild<QPlainTextEdit *>()->setPlainText(
	        QStringLiteral("start: 20250310T090000Z\nexdate: 20250317T090000Z,20250324T090000Z\nrule: FREQ=WEEKLY"));
	w.findChild<QPushButton *>(QStringLiteral("as_lines"))->click();
	rows = field_rows(w);
	CHECK(rows.size() == 3, "fixture: three rows");
	if (rows.size() != 3)
		return;
	time = rows[0]->findChild<QTimeEdit *>(QStringLiteral("field_time"));
	CHECK(time && time->isVisibleTo(&w) && time->time() == QTime(9, 0), "a UTC start read into its choosers");
	if (time)
		time->setTime(QTime(10, 0));
	CHECK(w.body_text().startsWith(QStringLiteral("start: 20250310T100000Z\n")), "and its Z kept when the time moves");
	CHECK(!rows[1]->findChild<QDateEdit *>(QStringLiteral("field_date"))->isVisibleTo(&w)
	              && rows[1]->findChild<QLineEdit *>(QStringLiteral("field_value"))->isVisibleTo(&w)
	              && !rows[2]->findChild<QDateEdit *>(QStringLiteral("field_date"))->isVisibleTo(&w),
	      "a list of dates and a rule stay typed");
	value = rows[0]->findChild<QLineEdit *>(QStringLiteral("field_value"));
	value->setText(QStringLiteral("2025031"));
	Q_EMIT value->textEdited(QStringLiteral("2025031"));
	CHECK(value->isVisibleTo(&w) && !rows[0]->findChild<QDateEdit *>(QStringLiteral("field_date"))->isVisibleTo(&w),
	      "a value that is no time is shown to type, the choosers off");
	/* A TASK's DUE DAY chosen the same way. */
	(void)w.open_afresh(w.open_id());
	CHECK(w.new_task(QStringLiteral("Taxes")), "fixture: a task");
	w.findChild<QPushButton *>(QStringLiteral("add_field"))->click();
	rows = field_rows(w);
	if (rows.size() == 1) {
		QComboBox *kind = rows[0]->findChild<QComboBox *>(QStringLiteral("field_kind"));

		kind->setCurrentIndex(kind->findText(QStringLiteral("due")));
		date = rows[0]->findChild<QDateEdit *>(QStringLiteral("field_date"));
		all_day = rows[0]->findChild<QCheckBox *>(QStringLiteral("field_all_day"));
		all_day->setChecked(true);
		date->setDate(QDate(2025, 4, 15));
	}
	CHECK(rows.size() == 1 && rows[0]->findChild<QDateEdit *>(QStringLiteral("field_date"))->isVisibleTo(&w)
	              && w.body_text() == QStringLiteral("due: 20250415"),
	      "a task's due day chosen as a date");
}

/* A RULE CHOSEN BY NAME, sec 1672: a weekly rule read as Every week, Every
 * weekday chosen and written; Other keeping a rule typed while it is
 * edited; a rule with no name typed; a row of another kind offering none. */
static void test_an_events_rule_is_chosen(void)
{
	QList<QWidget *> rows;
	QComboBox *repeat;
	QLineEdit *value;

	setup();
	fzn_notebook_view w(node_ask, nullptr);

	CHECK(w.new_event(QStringLiteral("Planning")), "fixture: an event");
	w.findChild<QPushButton *>(QStringLiteral("as_lines"))->click();
	w.findChild<QPlainTextEdit *>()->setPlainText(
	        QStringLiteral("start: 20250310T090000\nrule: FREQ=WEEKLY\nlocation: Room 4"));
	w.findChild<QPushButton *>(QStringLiteral("as_lines"))->click();
	rows = field_rows(w);
	CHECK(rows.size() == 3, "fixture: three rows");
	if (rows.size() != 3)
		return;
	repeat = rows[1]->findChild<QComboBox *>(QStringLiteral("field_repeat"));
	value = rows[1]->findChild<QLineEdit *>(QStringLiteral("field_value"));
	CHECK(repeat && value && repeat->isVisibleTo(&w) && repeat->currentText() == QStringLiteral("Every week")
	              && !value->isVisibleTo(&w),
	      "a weekly rule is read as Every week, nothing to type");
	CHECK(dynamic_cast<fzn_combo_box *>(repeat) != nullptr, "the rule's chooser is the hooked kind (sec 1357)");
	CHECK(!rows[2]->findChild<QComboBox *>(QStringLiteral("field_repeat"))->isVisibleTo(&w),
	      "a place offers no rule");
	if (!repeat || !value)
		return;
	repeat->setCurrentIndex(repeat->findText(QStringLiteral("Every weekday")));
	CHECK(w.body_text()
	              == QStringLiteral("start: 20250310T090000\nrule: FREQ=WEEKLY;BYDAY=MO,TU,WE,TH,FR\nlocation: Room 4"),
	      "Every weekday written as its rule");
	repeat->setCurrentIndex(repeat->findText(QStringLiteral("Other, typed")));
	CHECK(value->isVisibleTo(&w) && value->text() == QStringLiteral("FREQ=WEEKLY;BYDAY=MO,TU,WE,TH,FR"),
	      "Other shows the rule to type, as it was");
	value->setText(QStringLiteral("FREQ=DAILY"));
	Q_EMIT value->textEdited(QStringLiteral("FREQ=DAILY"));
	CHECK(value->isVisibleTo(&w) && repeat->currentText() == QStringLiteral("Other, typed")
	              && w.body_text().contains(QStringLiteral("\nrule: FREQ=DAILY\n")),
	      "and stays typed while edited, though it reads as a named one");
	CHECK(w.save(), "and saved");
	w.findChild<QPushButton *>(QStringLiteral("as_lines"))->click();
	w.findChild<QPlainTextEdit *>()->setPlainText(
	        QStringLiteral("start: 20250310T090000\nrule: FREQ=MONTHLY;BYMONTHDAY=-1"));
	w.findChild<QPushButton *>(QStringLiteral("as_lines"))->click();
	rows = field_rows(w);
	CHECK(rows.size() == 2 && rows[1]->findChild<QComboBox *>(QStringLiteral("field_repeat"))->currentText()
	                                  == QStringLiteral("Other, typed")
	              && rows[1]->findChild<QLineEdit *>(QStringLiteral("field_value"))->isVisibleTo(&w),
	      "a rule with no name is typed");
}

/* A REMINDER CHOSEN BY NAME, sec 1673: an imported alarm fifteen minutes
 * before read by its name and moved to an hour, its other lines kept and
 * its acknowledgement dropped; a new one added by name; one counted from
 * the end typed. */
static void test_an_events_reminder_is_chosen(void)
{
	QList<QWidget *> rows;
	QComboBox *remind;

	setup();
	fzn_notebook_view w(node_ask, nullptr);

	CHECK(w.new_event(QStringLiteral("Standup")), "fixture: an event");
	w.findChild<QPushButton *>(QStringLiteral("as_lines"))->click();
	w.findChild<QPlainTextEdit *>()->setPlainText(QStringLiteral(
	        "start: 20250310T090000\n"
	        "alarm: ACTION:DISPLAY\\nDESCRIPTION:Standup\\nTRIGGER:-PT15M\\nACKNOWLEDGED:20250303T084500Z\n"
	        "alarm: ACTION:DISPLAY\\nTRIGGER;RELATED=END:PT0S"));
	w.findChild<QPushButton *>(QStringLiteral("as_lines"))->click();
	rows = field_rows(w);
	CHECK(rows.size() == 3, "fixture: three rows");
	if (rows.size() != 3)
		return;
	remind = rows[1]->findChild<QComboBox *>(QStringLiteral("field_remind"));
	CHECK(remind && remind->isVisibleTo(&w) && remind->currentText() == QStringLiteral("15 minutes before")
	              && !rows[1]->findChild<QLineEdit *>(QStringLiteral("field_value"))->isVisibleTo(&w),
	      "an alarm fifteen minutes before is read by its name, nothing to type");
	CHECK(dynamic_cast<fzn_combo_box *>(remind) != nullptr, "the reminder's chooser is the hooked kind (sec 1357)");
	CHECK(!rows[0]->findChild<QComboBox *>(QStringLiteral("field_remind"))->isVisibleTo(&w),
	      "a start offers no reminder");
	CHECK(rows[2]->findChild<QComboBox *>(QStringLiteral("field_remind"))->currentText()
	                      == QStringLiteral("Other, typed")
	              && rows[2]->findChild<QLineEdit *>(QStringLiteral("field_value"))->isVisibleTo(&w),
	      "one counted from the end is typed");
	if (!remind)
		return;
	remind->setCurrentIndex(remind->findText(QStringLiteral("1 hour before")));
	CHECK(w.body_text().contains(QStringLiteral("\nalarm: ACTION:DISPLAY\\nDESCRIPTION:Standup\\nTRIGGER:-PT1H\n")),
	      "moved to an hour: its other lines kept, its acknowledgement dropped");
	w.findChild<QPushButton *>(QStringLiteral("add_field"))->click();
	rows = field_rows(w);
	if (rows.size() == 4) {
		QComboBox *kind = rows[3]->findChild<QComboBox *>(QStringLiteral("field_kind"));
		QComboBox *added;

		kind->setCurrentIndex(kind->findText(QStringLiteral("alarm")));
		added = rows[3]->findChild<QComboBox *>(QStringLiteral("field_remind"));
		CHECK(added->isVisibleTo(&w) && added->currentText() == QStringLiteral("When?"), "a new alarm asks when");
		added->setCurrentIndex(added->findText(QStringLiteral("5 minutes before")));
	}
	CHECK(rows.size() == 4
	              && w.body_text().endsWith(QStringLiteral("\nalarm: ACTION:DISPLAY\\nDESCRIPTION:Reminder\\nTRIGGER:-PT5M")),
	      "a new alarm five minutes before written whole");
	CHECK(w.save(), "and saved");
}

/* A BIRTHDAY CHOSEN, sec 1675: a date alone, no time and no All day; kept
 * dashed where it came dashed; one with no year typed. */
static void test_a_birthday_is_chosen(void)
{
	QList<QWidget *> rows;
	QDateEdit *date;

	setup();
	fzn_notebook_view w(node_ask, nullptr);

	CHECK(w.new_person(QStringLiteral("Grace Hopper")), "fixture: an entry");
	w.findChild<QPushButton *>(QStringLiteral("as_lines"))->click();
	w.findChild<QPlainTextEdit *>()->setPlainText(QStringLiteral("birthday: 1906-12-09\nbirthday: --1209\nemail: g@x.org"));
	w.findChild<QPushButton *>(QStringLiteral("as_lines"))->click();
	rows = field_rows(w);
	CHECK(rows.size() == 3, "fixture: three rows");
	if (rows.size() != 3)
		return;
	date = rows[0]->findChild<QDateEdit *>(QStringLiteral("field_date"));
	CHECK(date->isVisibleTo(&w) && date->date() == QDate(1906, 12, 9)
	              && !rows[0]->findChild<QTimeEdit *>(QStringLiteral("field_time"))->isVisibleTo(&w)
	              && !rows[0]->findChild<QCheckBox *>(QStringLiteral("field_all_day"))->isVisibleTo(&w)
	              && !rows[0]->findChild<QLineEdit *>(QStringLiteral("field_value"))->isVisibleTo(&w),
	      "a birthday is a date alone: no time, no All day, nothing to type");
	date->setDate(QDate(1906, 12, 10));
	CHECK(w.body_text().startsWith(QStringLiteral("birthday: 1906-12-10\n")), "moved, and kept dashed as it came");
	CHECK(!rows[1]->findChild<QDateEdit *>(QStringLiteral("field_date"))->isVisibleTo(&w)
	              && rows[1]->findChild<QLineEdit *>(QStringLiteral("field_value"))->isVisibleTo(&w)
	              && !rows[2]->findChild<QDateEdit *>(QStringLiteral("field_date"))->isVisibleTo(&w),
	      "one with no year, and an email, stay typed");
	w.findChild<QPushButton *>(QStringLiteral("add_field"))->click();
	rows = field_rows(w);
	if (rows.size() == 4) {
		QComboBox *kind = rows[3]->findChild<QComboBox *>(QStringLiteral("field_kind"));

		kind->setCurrentIndex(kind->findText(QStringLiteral("birthday")));
		rows[3]->findChild<QDateEdit *>(QStringLiteral("field_date"))->setDate(QDate(1815, 12, 10));
	}
	CHECK(rows.size() == 4 && w.body_text().endsWith(QStringLiteral("\nbirthday: 18151210")),
	      "a new one written as a date");
}

/* A ZONE CHOSEN, sec 1676: a zoned start's zone shown and changed by the
 * chooser, written as its type word; none for the device's own; hidden
 * for a whole day and a UTC time; a vendor's zone not listed kept. */
static void test_an_events_zone_is_chosen(void)
{
	QList<QWidget *> rows;
	QComboBox *zone;

	setup();
	fzn_notebook_view w(node_ask, nullptr);

	CHECK(w.new_event(QStringLiteral("Planning")), "fixture: an event");
	/* WHAT ONLY A PERSON'S ENTRY HAS is not asked of a start, sec 2195. */
	rows = field_rows(w);
	CHECK(rows.size() == 1 && !rows[0]->findChild<QLineEdit *>(QStringLiteral("field_type"))->isVisibleTo(&w)
	              && !rows[0]->findChild<QCheckBox *>(QStringLiteral("field_preferred"))->isVisibleTo(&w)
	              && rows[0]->findChild<QWidget *>(QStringLiteral("field_date"))->isVisibleTo(&w),
	      "a new event's start is asked its date, and neither a type nor whether it is preferred");
	w.findChild<QPushButton *>(QStringLiteral("as_lines"))->click();
	w.findChild<QPlainTextEdit *>()->setPlainText(QStringLiteral(
	        "start (Europe/Stockholm): 20250310T090000\nend: 20250310T100000Z\n"
	        "exdate (/example.org/Europe/Stockholm): 20250317T090000"));
	w.findChild<QPushButton *>(QStringLiteral("as_lines"))->click();
	rows = field_rows(w);
	CHECK(rows.size() == 3, "fixture: three rows");
	if (rows.size() != 3)
		return;
	zone = rows[0]->findChild<QComboBox *>(QStringLiteral("field_zone"));
	CHECK(zone && zone->isVisibleTo(&w) && zone->currentText() == QStringLiteral("Europe/Stockholm")
	              && !rows[0]->findChild<QLineEdit *>(QStringLiteral("field_type"))->isVisibleTo(&w),
	      "a zoned start shows its zone chosen, no type word to type");
	CHECK(dynamic_cast<fzn_combo_box *>(zone) != nullptr, "the zone's chooser is the hooked kind (sec 1357)");
	CHECK(!rows[1]->findChild<QComboBox *>(QStringLiteral("field_zone"))->isVisibleTo(&w),
	      "a UTC end offers no zone");
	if (!zone)
		return;
	zone->setCurrentIndex(zone->findData(QStringLiteral("America/New_York")));
	CHECK(w.body_text().startsWith(QStringLiteral("start (America/New_York): 20250310T090000\n")),
	      "another zone written as the type word, the wall-clock time kept");
	zone->setCurrentIndex(0);
	CHECK(w.body_text().startsWith(QStringLiteral("start: 20250310T090000\n")), "the device's own zone writes none");
	rows[0]->findChild<QCheckBox *>(QStringLiteral("field_all_day"))->setChecked(true);
	CHECK(!zone->isVisibleTo(&w), "a whole day offers no zone");
	w.findChild<QPushButton *>(QStringLiteral("as_lines"))->click();
	w.findChild<QPlainTextEdit *>()->setPlainText(
	        QStringLiteral("start (/example.org/Europe/Stockholm): 20250310T090000"));
	w.findChild<QPushButton *>(QStringLiteral("as_lines"))->click();
	rows = field_rows(w);
	zone = rows.size() == 1 ? rows[0]->findChild<QComboBox *>(QStringLiteral("field_zone")) : nullptr;
	CHECK(zone && zone->currentText() == QStringLiteral("/example.org/Europe/Stockholm")
	              && w.body_text() == QStringLiteral("start (/example.org/Europe/Stockholm): 20250310T090000"),
	      "a vendor's zone not listed is shown and kept");
}

/* A PRIORITY CHOSEN, sec 1677: a held 2 shown as High and left as it is;
 * Low chosen written 9; None writing none; one that is no priority typed;
 * an event's row offering none. */
static void test_a_tasks_priority_is_chosen(void)
{
	QList<QWidget *> rows;
	QComboBox *priority;

	setup();
	fzn_notebook_view w(node_ask, nullptr);

	CHECK(w.new_task(QStringLiteral("Taxes")), "fixture: a task");
	w.findChild<QPushButton *>(QStringLiteral("as_lines"))->click();
	w.findChild<QPlainTextEdit *>()->setPlainText(QStringLiteral("priority: 2\ndescription: the forms"));
	w.findChild<QPushButton *>(QStringLiteral("as_lines"))->click();
	rows = field_rows(w);
	CHECK(rows.size() == 2, "fixture: two rows");
	if (rows.size() != 2)
		return;
	priority = rows[0]->findChild<QComboBox *>(QStringLiteral("field_priority"));
	CHECK(priority && priority->isVisibleTo(&w) && priority->currentText() == QStringLiteral("High")
	              && !rows[0]->findChild<QLineEdit *>(QStringLiteral("field_value"))->isVisibleTo(&w)
	              && w.body_text() == QStringLiteral("priority: 2\ndescription: the forms"),
	      "a held 2 is shown as High and left as it is");
	/* A PREFERENCE's RANK KEPT BY AN EDIT, sec 1691: an entry's email
	 * preferred at 5 stays 5 when another row moves. */
	{
		fzn_notebook_view ranked(node_ask, nullptr);
		QList<QWidget *> both;

		CHECK(ranked.new_person(QStringLiteral("Ann")), "fixture: an entry");
		ranked.findChild<QPushButton *>(QStringLiteral("as_lines"))->click();
		ranked.findChild<QPlainTextEdit *>()->setPlainText(QStringLiteral("email *5: ann@example.org\nnote: hi"));
		ranked.findChild<QPushButton *>(QStringLiteral("as_lines"))->click();
		both = field_rows(ranked);
		CHECK(both.size() == 2 && both[0]->findChild<QCheckBox *>(QStringLiteral("field_preferred"))->isChecked(),
		      "fixture: two rows, the email preferred");
		if (both.size() == 2) {
			QLineEdit *note = both[1]->findChild<QLineEdit *>(QStringLiteral("field_value"));
			QPlainTextEdit *box = both[1]->findChild<QPlainTextEdit *>(QStringLiteral("field_prose"));

			if (box && box->isVisibleTo(&ranked))
				box->setPlainText(QStringLiteral("hello"));
			else if (note) {
				note->setText(QStringLiteral("hello"));
				Q_EMIT note->textEdited(note->text());
			}
		}
		CHECK(ranked.body_text() == QStringLiteral("email *5: ann@example.org\nnote: hello"),
		      "the note edited, the email still preferred at 5");
	}
	/* A ROW TURNED INTO A PRIORITY while its band chooser is hooked up:
	 * showing the 2 as High must not write High's 1 over it. */
	{
		fzn_notebook_view turned(node_ask, nullptr);
		QList<QWidget *> one;
		QComboBox *kind;

		CHECK(turned.new_task(QStringLiteral("Rent")), "fixture: another task");
		turned.findChild<QPushButton *>(QStringLiteral("as_lines"))->click();
		turned.findChild<QPlainTextEdit *>()->setPlainText(QStringLiteral("percent: 2"));
		turned.findChild<QPushButton *>(QStringLiteral("as_lines"))->click();
		one = field_rows(turned);
		kind = one.size() == 1 ? one[0]->findChild<QComboBox *>(QStringLiteral("field_kind")) : nullptr;
		CHECK(kind && kind->findText(QStringLiteral("priority")) >= 0, "fixture: a row whose kind can turn");
		if (kind)
			kind->setCurrentIndex(kind->findText(QStringLiteral("priority")));
		CHECK(turned.body_text() == QStringLiteral("priority: 2"), "a 2 turned into a priority stays 2");
	}
	CHECK(dynamic_cast<fzn_combo_box *>(priority) != nullptr, "the priority's chooser is the hooked kind (sec 1357)");
	CHECK(!rows[1]->findChild<QComboBox *>(QStringLiteral("field_priority"))->isVisibleTo(&w),
	      "a description offers no priority");
	if (!priority)
		return;
	priority->setCurrentIndex(priority->findText(QStringLiteral("Low")));
	CHECK(w.body_text() == QStringLiteral("priority: 9\ndescription: the forms"), "Low written as 9");
	priority->setCurrentIndex(priority->findText(QStringLiteral("None")));
	CHECK(w.body_text() == QStringLiteral("description: the forms"), "None writes no priority");
	w.findChild<QPushButton *>(QStringLiteral("as_lines"))->click();
	w.findChild<QPlainTextEdit *>()->setPlainText(QStringLiteral("priority: urgent"));
	w.findChild<QPushButton *>(QStringLiteral("as_lines"))->click();
	rows = field_rows(w);
	CHECK(rows.size() == 1 && !rows[0]->findChild<QComboBox *>(QStringLiteral("field_priority"))->isVisibleTo(&w)
	              && rows[0]->findChild<QLineEdit *>(QStringLiteral("field_value"))->isVisibleTo(&w),
	      "one that is no priority is typed");
}

/* PROSE IN A BOX OF LINES, sec 1678: a description's paragraphs shown as
 * lines and written back with their breaks; a place offering none. */
static void test_a_description_keeps_its_lines(void)
{
	QList<QWidget *> rows;
	QPlainTextEdit *prose;

	setup();
	fzn_notebook_view w(node_ask, nullptr);

	CHECK(w.new_event(QStringLiteral("Planning")), "fixture: an event");
	w.findChild<QPushButton *>(QStringLiteral("as_lines"))->click();
	w.findChild<QPlainTextEdit *>()->setPlainText(
	        QStringLiteral("start: 20250310T090000\ndescription: Agenda:\\n1. budget\nlocation: Room 4"));
	w.findChild<QPushButton *>(QStringLiteral("as_lines"))->click();
	rows = field_rows(w);
	CHECK(rows.size() == 3, "fixture: three rows");
	if (rows.size() != 3)
		return;
	prose = rows[1]->findChild<QPlainTextEdit *>(QStringLiteral("field_prose"));
	CHECK(prose && prose->isVisibleTo(&w) && prose->toPlainText() == QStringLiteral("Agenda:\n1. budget")
	              && !rows[1]->findChild<QLineEdit *>(QStringLiteral("field_value"))->isVisibleTo(&w),
	      "a description is shown as its lines, nothing on one line to type");
	CHECK(!rows[2]->findChild<QPlainTextEdit *>(QStringLiteral("field_prose"))->isVisibleTo(&w),
	      "a place is one line");
	if (!prose)
		return;
	prose->setPlainText(QStringLiteral("Agenda:\n1. budget\n2. hiring"));
	CHECK(w.body_text() == QStringLiteral("start: 20250310T090000\ndescription: Agenda:\\n1. budget\\n2. hiring\n"
	                                      "location: Room 4"),
	      "a line added written back with its breaks");
	CHECK(w.save(), "and saved");
}

/* AN ADDRESS IN ITS PARTS, sec 1679: an ADR shown as street, city and the
 * rest, unescaped; a city moved written back escaped, the post office box
 * kept; a part that is a list typed; a phone offering none. */
static void test_an_address_is_filled_in(void)
{
	QList<QWidget *> rows;
	QLineEdit *street, *city;

	setup();
	fzn_notebook_view w(node_ask, nullptr);

	CHECK(w.new_person(QStringLiteral("Grace Hopper")), "fixture: an entry");
	w.findChild<QPushButton *>(QStringLiteral("as_lines"))->click();
	w.findChild<QPlainTextEdit *>()->setPlainText(QStringLiteral(
	        "address (home): Box 9;;1 Main St\\\\; rear;Springfield;IL;62701;USA\n"
	        "address: ;;a\\,b,c;;;;\nphone: 555"));
	w.findChild<QPushButton *>(QStringLiteral("as_lines"))->click();
	rows = field_rows(w);
	CHECK(rows.size() == 3, "fixture: three rows");
	if (rows.size() != 3)
		return;
	street = rows[0]->findChild<QLineEdit *>(QStringLiteral("field_address_street"));
	city = rows[0]->findChild<QLineEdit *>(QStringLiteral("field_address_locality"));
	CHECK(street && city && street->isVisibleTo(&w) && street->text() == QStringLiteral("1 Main St; rear")
	              && city->text() == QStringLiteral("Springfield")
	              && rows[0]->findChild<QLineEdit *>(QStringLiteral("field_address_country"))->text()
	                         == QStringLiteral("USA")
	              && !rows[0]->findChild<QLineEdit *>(QStringLiteral("field_value"))->isVisibleTo(&w),
	      "an address shown in its parts, unescaped, nothing on one line to type");
	CHECK(!rows[1]->findChild<QWidget *>(QStringLiteral("field_address"))->isVisibleTo(&w)
	              && rows[1]->findChild<QLineEdit *>(QStringLiteral("field_value"))->isVisibleTo(&w),
	      "one whose part is a list is typed");
	CHECK(!rows[2]->findChild<QWidget *>(QStringLiteral("field_address"))->isVisibleTo(&w), "a phone has no parts");
	if (!city)
		return;
	city->setText(QStringLiteral("Arlington, VA"));
	Q_EMIT city->textEdited(QStringLiteral("Arlington, VA"));
	CHECK(w.body_text().startsWith(QStringLiteral("address (home): Box 9;;1 Main St\\\\; rear;Arlington\\\\, VA;IL;62701;USA\n")),
	      "a city moved written back escaped, the post office box kept");
	CHECK(w.save(), "and saved");
}

/* A MAIL IS READ, NOT EDITED, sec 1636: imported, opened as its headers
 * and its text decoded, the lines read-only and a save leaving the
 * message as it came. */
/* AN ENTRY's PHOTO, sec 1701: vCard 3.0's base64 and 4.0's data URI shown,
 * none where the entry has none. */
static void test_a_persons_photo_is_shown(void)
{
#define PNG_1X1 "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg=="
	static const char vcf[] = "BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Anna Three\r\nPHOTO;ENCODING=b;TYPE=PNG:" PNG_1X1
	                          "\r\nEND:VCARD\r\n"
	                          "BEGIN:VCARD\r\nVERSION:4.0\r\nFN:Bo Four\r\nPHOTO:data:image/png;base64," PNG_1X1
	                          "\r\nEND:VCARD\r\n"
	                          "BEGIN:VCARD\r\nVERSION:4.0\r\nFN:Cy None\r\nTEL:1\r\nEND:VCARD\r\n";
#undef PNG_1X1
	char path[64];
	FILE *f;
	QStringList ids;
	int i;

	setup();
	fzn_notebook_view w(node_ask, nullptr);
	QLabel *photo = w.findChild<QLabel *>(QStringLiteral("person_photo"));

	snprintf(path, sizeof(path), "/tmp/fzn-view-photo-%ld.vcf", (long)getpid());
	f = fopen(path, "wb");
	CHECK(f && fwrite(vcf, 1u, sizeof(vcf) - 1u, f) == sizeof(vcf) - 1u, "fixture: three cards");
	if (f)
		(void)fclose(f);
	CHECK(settled(w, w.import_file(QString::fromLatin1(path))) && w.list()->count() == 3, "fixture: three entries");
	ids = w.listed_ids();
	for (i = 0; i < w.list()->count(); i++) {
		const QString name = w.list()->item(i)->text();

		CHECK(w.open_note(ids.value(i)), "fixture: an entry opened");
		if (name == QStringLiteral("Cy None"))
			CHECK(photo && !photo->isVisibleTo(&w), "an entry with no photo shows one");
		else
			CHECK(photo && photo->isVisibleTo(&w) && !photo->pixmap().isNull()
			              && photo->accessibleName() == QStringLiteral("Photo of %1").arg(name),
			      "an entry's photo not shown, or not named");
	}
	(void)remove(path);
}

static void test_a_mail_is_shown_read(void)
{
	static const char eml[] = "From: =?utf-8?Q?Gr=C3=A5_Hopper?= <grace@example.org>\r\n"
	                          "To: Anna <anna@example.org>\r\n"
	                          "Subject: Lunch\r\n"
	                          "Message-ID: <view@example.org>\r\n"
	                          "Content-Type: text/plain; charset=utf-8\r\n"
	                          "Content-Transfer-Encoding: base64\r\n"
	                          "\r\n"
	                          "Tm9vZGxlcyBhdCBub29uLg==\r\n";
	char path[64];
	FILE *f;
	QString id, shown;

	setup();
	fzn_notebook_view w(node_ask, nullptr);

	snprintf(path, sizeof(path), "/tmp/fzn-view-mail-%ld.eml", (long)getpid());
	f = fopen(path, "wb");
	CHECK(f && fwrite(eml, 1u, sizeof(eml) - 1u, f) == sizeof(eml) - 1u, "fixture: a message");
	if (f)
		(void)fclose(f);
	CHECK(settled(w, w.import_file(QString::fromLatin1(path))) && w.list()->count() == 1
	              && w.list()->item(0)->text() == QStringLiteral("Lunch"),
	      "a mail imported, listed by its subject");
	id = w.listed_ids().value(0);
	/* READ AS IT IS SHOWN, sec 1697: once, a refresh asking nothing. */
	{
		static const fzn_buckets_t read_b = { &OPS, &HASH };
		static fzn_node_identity_t reader;
		static fzn_node_records_t nr = { &read_b, &SIGN, &reader, now_ms, NULL, NULL, NULL, NULL, NULL };
		static char raw[256];

		memset(&reader, 0, sizeof(reader));
		memcpy(reader.pubkey, SELF, FZN_PUBKEY_LEN);
		reader.sign = &SIGN;
		notes.records = &nr;
		marks_asked = 0;
		CHECK(node_ask(nullptr, "get mail unread", raw, sizeof(raw)) && !strncmp(raw, "ok 1", 4u),
		      "fixture: the mail unread");
		CHECK(w.open_note(id) && marks_asked == 1 && node_ask(nullptr, "get mail unread", raw, sizeof(raw))
		              && !strncmp(raw, "ok 0", 4u),
		      "a mail shown was not marked read");
		w.refresh();
		CHECK(marks_asked == 1, "the mail shown marked again on a refresh");
		notes.records = NULL;
	}
	shown = w.body_text();
	CHECK(shown == QStringLiteral("From: Grå Hopper <grace@example.org>\nTo: Anna <anna@example.org>\n\n"
	                              "Noodles at noon."),
	      "shown as its sender, its recipient and its text, base64 and the encoded word undone");
	CHECK(w.findChild<QPlainTextEdit *>()->isReadOnly(), "read-only");
	w.findChild<QLineEdit *>(QStringLiteral("note_title"))->setText(QStringLiteral("Lunch on Friday"));
	CHECK(w.save() && w.open_note(id) && w.body_text() == shown && w.title_text() == QStringLiteral("Lunch on Friday"),
	      "a save renames it and leaves the message as it came");
	{
		static char raw[8192];
		const QByteArray line = QStringLiteral("get note %1 text").arg(id).toUtf8();

		CHECK(node_ask(nullptr, line.constData(), raw, sizeof(raw)) && strstr(raw, "Tm9vZGxlcyBhdCBub29uLg==")
		              && strstr(raw, "Content-Transfer-Encoding:"),
		      "its stored text still the message itself, base64 and all");
	}
	{
		auto *parts = w.findChild<QComboBox *>(QStringLiteral("mail_parts"));

		CHECK(parts && !parts->isVisibleTo(&w), "a mail with no attachment shows no attachments");
	}
	(void)remove(path);
}

/* A MAIL's ATTACHMENT, sec 1643: listed under its text by name, type and
 * size, and saved alone through the node, base64 undone. */
static void test_a_mails_attachment_is_saved(void)
{
	static const char eml[] = "From: Grace <grace@example.org>\r\n"
	                          "Subject: Harbour\r\n"
	                          "Message-ID: <harbour-view@example.org>\r\n"
	                          "Content-Type: multipart/mixed; boundary=b\r\n"
	                          "\r\n"
	                          "--b\r\nContent-Type: text/plain\r\n\r\nHere is the photo of the harbour.\r\n"
	                          "--b\r\nContent-Type: image/jpeg\r\n"
	                          "Content-Disposition: attachment; filename=\"harbour.jpg\"\r\n"
	                          "Content-Transfer-Encoding: base64\r\n\r\n"
	                          "/9j/4AAQSkZJRg==\r\n"
	                          "--b\r\nContent-Type: text/plain\r\nContent-Disposition: attachment; filename=notes.txt\r\n\r\n"
	                          "tide\r\n--b--\r\n";
	char path[64], out[64], got[32];
	FILE *f;
	size_t n = 0;

	setup();
	fzn_notebook_view w(node_ask, nullptr);

	snprintf(path, sizeof(path), "/tmp/fzn-view-part-%ld.eml", (long)getpid());
	snprintf(out, sizeof(out), "/tmp/fzn-view-part-%ld.jpg", (long)getpid());
	f = fopen(path, "wb");
	CHECK(f && fwrite(eml, 1u, sizeof(eml) - 1u, f) == sizeof(eml) - 1u, "fixture: a message");
	if (f)
		(void)fclose(f);
	CHECK(settled(w, w.import_file(QString::fromLatin1(path))) && w.open_note(w.listed_ids().value(0)), "a mail opened");
	auto *parts = w.findChild<QComboBox *>(QStringLiteral("mail_parts"));
	CHECK(parts && parts->isVisibleTo(&w) && parts->count() == 2
	              && parts->itemText(0) == QStringLiteral("harbour.jpg (image/jpeg, 10 bytes)")
	              && parts->itemText(1) == QStringLiteral("notes.txt (text/plain, 4 bytes)"),
	      "its photo and its notes listed by name, type and size");
	if (parts)
		parts->setCurrentIndex(1);
	w.refresh();
	CHECK(parts && parts->count() == 2 && parts->currentIndex() == 1, "and a refresh keeps the list and the choice");
	CHECK(w.save_part(0, QString::fromLatin1(out)) && (f = fopen(out, "rb")) != nullptr
	              && (n = fread(got, 1u, sizeof(got), f), fclose(f) == 0) && n == 10u
	              && !memcmp(got, "\xff\xd8\xff\xe0\x00\x10JFIF", 10u),
	      "saved alone, base64 undone");
	CHECK(!w.save_part(2, QString::fromLatin1(out)), "an attachment not there is not saved");
	/* A PHONE's PICKED PLACE, sec 1532: staged, the node writing a file
	 * in the cache, copied out over what is there (fuzzypickles, inbox
	 * 20261203T1819Z). */
	(void)remove(out);
	f = fopen(out, "wb");
	CHECK(f && fclose(f) == 0, "fixture: the picker's empty document");
	fzn_stage_force(true);
	n = 0;
	CHECK(w.save_part(1, QString::fromLatin1(out)) && (f = fopen(out, "rb")) != nullptr
	              && (n = fread(got, 1u, sizeof(got), f), fclose(f) == 0) && n == 4u && !memcmp(got, "tide", 4u),
	      "saved to a picked place through a staged copy");
	fzn_stage_force(false);
	(void)remove(path);
	(void)remove(out);
}

/* AN INVITATION ADDED TO THE CALENDAR, sec 1666: a mail's calendar part
 * imported into the folder open; a later mail's moved meeting replacing
 * it; a part of another type offered nothing. */
static bool write_eml(const char *path, const char *eml)
{
	FILE *f = fopen(path, "wb");
	const size_t n = strlen(eml);

	return f && fwrite(eml, 1u, n, f) == n && fclose(f) == 0;
}

static int listed_with(fzn_notebook_view &w, const QString &text)
{
	int i, n = 0;

	for (i = 0; i < w.list()->count(); i++)
		if (w.list()->item(i)->text().contains(text))
			n++;
	return n;
}

static int listed_row(fzn_notebook_view &w, const QString &text)
{
	int i;

	for (i = 0; i < w.list()->count(); i++)
		if (w.list()->item(i)->text().contains(text))
			return i;
	return -1;
}

static void test_an_invitation_is_added_to_the_calendar(void)
{
	static const char first[] =
	        "From: Ada <ada@example.org>\r\nSubject: Invitation: Board\r\nMessage-ID: <inv-1@example.org>\r\n"
	        "Content-Type: multipart/mixed; boundary=b\r\n\r\n"
	        "--b\r\nContent-Type: text/plain\r\n\r\nPlease come.\r\n"
	        "--b\r\nContent-Type: text/calendar; method=REQUEST\r\nContent-Disposition: attachment; filename=invite.ics\r\n\r\n"
	        "BEGIN:VCALENDAR\r\nMETHOD:REQUEST\r\nBEGIN:VEVENT\r\nUID:board@example.org\r\nSEQUENCE:0\r\n"
	        "DTSTART:20300301T090000Z\r\nSUMMARY:Board meeting\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
	        "--b\r\nContent-Type: text/plain\r\nContent-Disposition: attachment; filename=agenda.txt\r\n\r\n"
	        "items\r\n--b--\r\n";
	static const char moved[] =
	        "From: Ada <ada@example.org>\r\nSubject: Updated: Board\r\nMessage-ID: <inv-2@example.org>\r\n"
	        "Content-Type: multipart/mixed; boundary=b\r\n\r\n"
	        "--b\r\nContent-Type: text/calendar; method=REQUEST\r\nContent-Disposition: attachment; filename=invite.ics\r\n\r\n"
	        "BEGIN:VCALENDAR\r\nMETHOD:REQUEST\r\nBEGIN:VEVENT\r\nUID:board@example.org\r\nSEQUENCE:1\r\n"
	        "DTSTART:20300301T100000Z\r\nSUMMARY:Board meeting moved\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
	        "--b--\r\n";
	QStringList log;
	char path[64];
	int row;

	setup();
	fzn_notebook_view w(node_ask, nullptr);
	w.set_log([&log](const QString &l) { log << l; });
	snprintf(path, sizeof(path), "/tmp/fzn-view-invite-%ld.eml", (long)getpid());
	CHECK(write_eml(path, first) && settled(w, w.import_file(QString::fromLatin1(path))) && w.list()->count() == 1
	              && w.open_note(w.listed_ids().value(0)),
	      "fixture: an invitation opened");
	auto *parts = w.findChild<QComboBox *>(QStringLiteral("mail_parts"));
	auto *add = w.findChild<QPushButton *>(QStringLiteral("import_part"));
	CHECK(parts && add && parts->count() == 2 && parts->currentIndex() == 0 && add->isVisibleTo(&w)
	              && add->text() == QStringLiteral("Add to calendar"),
	      "its calendar part offers Add to calendar");
	/* NO WIDER THAN A PHONE, sec 1681 (fuzzypickles, inbox 20261204T1300Z):
	 * the row wraps, so it needs no more than its widest piece, and its
	 * chooser does not ask for its whole longest name, so no piece needs
	 * that name -- each half caught alone by its own check. */
	{
		auto *bar = w.findChild<QWidget *>(QStringLiteral("mail_parts_bar"));
		const int name = parts ? parts->fontMetrics().horizontalAdvance(parts->itemText(0)) : 0;

		CHECK(bar && parts && add && bar->minimumSizeHint().width() < name + add->sizeHint().width(),
		      "the attachments row needs a part's whole name beside its button: a phone scrolls sideways");
		CHECK(parts && parts->sizeHint().width() < name,
		      "the attachments chooser asks for its whole longest name: a phone scrolls sideways");
	}
	if (parts)
		parts->setCurrentIndex(1);
	CHECK(add && !add->isVisibleTo(&w) && !settled(w, w.import_part(1)), "a text part offers nothing, and is not imported");
	if (parts)
		parts->setCurrentIndex(0);
	log.clear();
	CHECK(settled(w, w.import_part(0)) && w.list()->count() == 2 && listed_with(w, QStringLiteral("Board meeting")) == 1
	              && log.join(QLatin1Char('\n')).contains(QStringLiteral("Imported 1 note")),
	      "added: the meeting beside the mail");
	CHECK(settled(w, w.import_part(0)) && w.list()->count() == 2, "added again: held already, not twice");
	CHECK(write_eml(path, moved) && settled(w, w.import_file(QString::fromLatin1(path))) && w.list()->count() == 3,
	      "fixture: the update arrives");
	row = listed_row(w, QStringLiteral("Updated: Board"));
	log.clear();
	CHECK(row >= 0 && w.open_note(w.listed_ids().value(row)) && settled(w, w.import_part(0)) && w.list()->count() == 3
	              && listed_with(w, QStringLiteral("Board meeting moved")) == 1
	              && log.join(QLatin1Char('\n')).contains(QStringLiteral("replaced by a later revision")),
	      "the update's part replaces the meeting held, said so");
	(void)remove(path);
}

/* A FOLDER EXPORTED, secs 1655-1656: its mail as an mbox, its address
 * book as a .vcf, its calendar as an .ics, the kind it holds most of
 * offered first, a phone's picked place through a staged copy. */
static int file_holds(const char *path, char *got, size_t cap, size_t *n)
{
	FILE *f = fopen(path, "rb");

	if (!f)
		return 0;
	*n = fread(got, 1u, cap - 1u, f);
	got[*n] = '\0';
	return fclose(f) == 0;
}

static void test_a_folder_is_exported(void)
{
	static const char eml[] = "From: Grace <grace@example.org>\r\n"
	                          "Subject: Tide\r\n"
	                          "Message-ID: <tide@example.org>\r\n"
	                          "Date: Wed, 4 Dec 2024 12:00:00 +0000\r\n"
	                          "\r\n"
	                          "From the harbour, the tide.\r\n";
	static const char vcf[] = "BEGIN:VCARD\r\nVERSION:4.0\r\nFN:Anna\r\nEND:VCARD\r\n"
	                          "BEGIN:VCARD\r\nVERSION:4.0\r\nFN:Erik\r\nEND:VCARD\r\n";
	static const char empty_calendar[] = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//fuzznet//notes//EN\r\n"
	                                     "END:VCALENDAR\r\n";
	static char got[4096];
	char in[64], out[64];
	QStringList log;
	size_t n = 0;
	FILE *f;

	setup();
	fzn_notebook_view w(node_ask, nullptr);

	w.set_log([&log](const QString &l) { log << l; });
	snprintf(in, sizeof(in), "/tmp/fzn-view-export-%ld.eml", (long)getpid());
	snprintf(out, sizeof(out), "/tmp/fzn-view-export-%ld.out", (long)getpid());
	CHECK(w.new_folder(QStringLiteral("Inbox")) && w.descend(w.listed_ids().value(0), QStringLiteral("Inbox")),
	      "fixture: a folder");
	f = fopen(in, "wb");
	CHECK(f && fwrite(eml, 1u, sizeof(eml) - 1u, f) == sizeof(eml) - 1u && fclose(f) == 0
	              && settled(w, w.import_file(QString::fromLatin1(in))) && w.list()->count() == 1,
	      "fixture: a mail in it");
	CHECK(w.export_kind() == FZN_RPC_FOLDER_MBOX, "a folder of mail offers an mbox first");
	CHECK(settled(w, w.export_folder(QString::fromLatin1(out), FZN_RPC_FOLDER_MBOX)) && file_holds(out, got, sizeof(got), &n)
	              && !strncmp(got, "From grace@example.org Wed Dec  4 12:00:00 2024\r\nFrom: Grace", 58u)
	              && strstr(got, "\r\n\r\n>From the harbour, the tide.\r\n\r\n")
	              && log.last().startsWith(QStringLiteral("Exported 1 mail, ")),
	      "its mail written as an mbox, its From line quoted, and said");
	f = fopen(in, "wb");
	CHECK(f && fwrite(vcf, 1u, sizeof(vcf) - 1u, f) == sizeof(vcf) - 1u && fclose(f) == 0
	              && settled(w, w.import_file(QString::fromLatin1(in))) && w.list()->count() == 3,
	      "fixture: two address-book entries beside it");
	CHECK(w.export_kind() == FZN_RPC_FOLDER_VCF, "two entries to one mail: the address book offered first");
	/* A PAGE AN ENTRY, so the export takes several (sec 1657), how far
	 * said between them and not left said after (sec 1705). */
	notes.import_batch = 1u;
	importing_view = &w;
	said_between.clear();
	CHECK(settled(w, w.export_folder(QString::fromLatin1(out), FZN_RPC_FOLDER_VCF)) && file_holds(out, got, sizeof(got), &n)
	              && strstr(got, "FN:Anna\r\n") && strstr(got, "FN:Erik\r\n") && !strstr(got, "Grace")
	              && log.last().startsWith(QStringLiteral("Exported 2 entries, "))
	              && said_between.startsWith(QStringLiteral("Exporting: ")) && !w.status().startsWith(QStringLiteral("Exporting")),
	      "its address book written as a .vcf, the mail no part of it, in pages, how far said between and not after");
	if (failures)
		fprintf(stderr, "    [%s] [%s]\n", said_between.toUtf8().constData(), w.status().toUtf8().constData());
	/* STOPPED after its first page (sec 1710): the import begun, the view
	 * refusing other long work meanwhile, and the stop said. */
	{
		const bool begun = w.import_file(QString::fromLatin1(in));
		QCoreApplication::processEvents();
		const bool busy = w.working() && !w.export_folder(QString::fromLatin1(out), FZN_RPC_FOLDER_VCF)
		                  && log.last().startsWith(QStringLiteral("Other work runs here"));
		w.stop();
		CHECK(begun && busy && !w.working() && log.last().startsWith(QStringLiteral("Stopped importing; ")),
		      "an import was not live, refused nothing meanwhile, or was not said stopped");
	}
	notes.import_batch = 0u;
	importing_view = nullptr;
	/* A PHONE's PICKED PLACE, sec 1532: staged, copied out over what the
	 * picker made. */
	(void)remove(out);
	f = fopen(out, "wb");
	CHECK(f && fclose(f) == 0, "fixture: the picker's empty document");
	fzn_stage_force(true);
	CHECK(settled(w, w.export_folder(QString::fromLatin1(out), FZN_RPC_FOLDER_ICS)) && file_holds(out, got, sizeof(got), &n)
	              && n == sizeof(empty_calendar) - 1u && !memcmp(got, empty_calendar, n)
	              && log.last().startsWith(QStringLiteral("Exported 0 items, ")),
	      "a calendar with nothing in it written to a picked place, through a staged copy");
	fzn_stage_force(false);
	CHECK(!settled(w, w.export_folder(QString::fromLatin1(out), 3)) && !settled(w, w.export_folder(QString(), FZN_RPC_FOLDER_MBOX)),
	      "a format past the three, or no place, refused");
	(void)remove(in);
	(void)remove(out);
}

/* EVERYTHING AS FILES, sec 2195, and those files read back: a note, a list with
 * its ticks, a folder in it, a title no file may have, and the folder's mail. */
static void test_a_folder_as_files(void)
{
	QTemporaryDir dir;
	QStringList log;
	static char got[4096];
	size_t n = 0;

	setup();
	fzn_notebook_view w(node_ask, nullptr);
	w.answer_binary(node_binary, nullptr);
	w.set_log([&log](const QString &l) { log << l; });
	CHECK(dir.isValid() && w.new_folder(QStringLiteral("Cabin")) && w.descend(w.listed_ids().value(0), QStringLiteral("Cabin"))
	              && w.new_note(QStringLiteral("Packing")),
	      "fixture: a folder with a note");
	w.findChild<QPlainTextEdit *>()->setPlainText(QStringLiteral("warm socks\n\nmap"));
	w.set_labels_text(QStringLiteral("home, trip"));
	CHECK(w.save() && w.new_list(QStringLiteral("shopping")) && w.add_item(QStringLiteral("milk")) && w.add_item(QStringLiteral("eggs"))
	              && w.toggle_item(0) && w.new_folder(QStringLiteral("Food")),
	      "fixture: a list and a folder beside it");
	const int food = (int)w.listed_texts().indexOf(QStringLiteral("Food/"));
	CHECK(food >= 0 && w.descend(w.listed_ids().value(food), QStringLiteral("Food")) && w.new_note(QStringLiteral("Soup: red / white")),
	      "fixture: a note in it");
	w.findChild<QPlainTextEdit *>()->setPlainText(QStringLiteral("beans"));
	CHECK(w.save(), "fixture: written");
	/* TWO OF ONE NAME, as two notes a person never named are. */
	for (const char *words : { "the one", "the other" }) {
		CHECK(w.new_note(QStringLiteral("Untitled")), "fixture: a note of a name taken");
		w.findChild<QPlainTextEdit *>()->setPlainText(QString::fromLatin1(words));
		CHECK(w.save(), "fixture: written");
	}
	w.ascend();
	const QString out = dir.filePath(QStringLiteral("Cabin"));
	CHECK(settled(w, w.export_files(dir.path())) && log.last().startsWith(QStringLiteral("Exported to %1: 5 note(s)").arg(out)),
	      "a folder was not written as files, or where was not said");
	CHECK(file_holds((out + "/Packing.md").toLocal8Bit().constData(), got, sizeof(got), &n) && strstr(got, "title: \"Packing\"\n")
	              && strstr(got, "  - \"home\"\n  - \"trip\"\n") && strstr(got, "---\n\nwarm socks\n\nmap\n"),
	      "a note is not in its file as it was written");
	CHECK(file_holds((out + "/shopping.md").toLocal8Bit().constData(), got, sizeof(got), &n) && strstr(got, "- [x] milk\n- [ ] eggs\n"),
	      "a list is not in its file, each item with its box");
	CHECK(QFile::exists(out + "/Food/Soup_ red _ white.md"), "a title no file may have was not given one it may");
	QString both;
	for (const char *name : { "/Food/Untitled.md", "/Food/Untitled (2).md" })
		both += file_holds((out + name).toLocal8Bit().constData(), got, sizeof(got), &n) ? QString::fromUtf8(got) : QString();
	CHECK(both.contains(QStringLiteral("the one")) && both.contains(QStringLiteral("the other")), "of two notes of one name one was written over the other");
	CHECK(settled(w, w.export_files(dir.path())) && QFile::exists(out + " (2)/Packing.md"), "a second export wrote into the first");
	CHECK(!w.export_files(QString()), "an export to nowhere was begun");
	/* READ BACK WHERE NOTHING IS, as on another program's first day here. */
	setup();
	fzn_notebook_view r(node_ask, nullptr);
	const auto body = [&r](const QString &title) {
		for (int i = 0; i < r.listed_texts().size(); i++)
			if (r.listed_texts()[i].startsWith(title) && r.open_note(r.listed_ids()[i]))
				return r.body_text();
		return QStringLiteral("none");
	};

	r.answer_binary(node_binary, nullptr);
	r.set_log([&log](const QString &l) { log << l; });
	CHECK(settled(r, r.import_file(out)) && log.join(QLatin1Char('\n')).contains(QStringLiteral("Imported ")) && r.list()->count() == 3,
	      "the files were not read back");
	CHECK(body(QStringLiteral("Packing")) == QStringLiteral("warm socks\n\nmap")
	              && r.listed_texts().contains(QStringLiteral("Packing  [home, trip]")),
	      "a note read back is another");
	CHECK(body(QStringLiteral("shopping")) == QStringLiteral("[x] milk\n[ ] eggs"), "a list read back is another");
	const int again = (int)r.listed_texts().indexOf(QStringLiteral("Food/"));
	CHECK(again >= 0 && r.descend(r.listed_ids().value(again), QStringLiteral("Food"))
	              && body(QStringLiteral("Soup: red / white")) == QStringLiteral("beans"),
	      "the folder in it is not one, or its note's title is the file's");
	r.ascend();
	CHECK(settled(r, r.import_file(out)) && r.list()->count() == 3, "read a second time, there are two of each");
}

/* AN ALARM HANDED IN, sec 1638: the host's `event alarm ID` said as the
 * note's title, in the status line and to the host's callback; any other
 * subject, or a name that is no id, passes. */
static void test_an_alarm_is_said(void)
{
	QString told_id, told_title;
	int told = 0;
	QString id;

	setup();
	fzn_notebook_view w(node_ask, nullptr);

	w.set_alarm([&](const QString &i, const QString &t) {
		told++;
		told_id = i;
		told_title = t;
	});
	CHECK(w.new_event(QStringLiteral("Ring the bell")), "fixture: an event");
	id = w.open_id();
	w.on_event(QStringLiteral("note"), id);
	w.on_event(QStringLiteral("alarm"), QStringLiteral("cafe"));
	CHECK(told == 0, "another subject, or no id, is not an alarm");
	w.on_event(QStringLiteral("alarm"), id);
	CHECK(told == 1 && told_id == id && told_title == QStringLiteral("Ring the bell"),
	      "the alarm handed to the host with the note's title");
	CHECK(w.status() == QStringLiteral("Alarm: Ring the bell"), "and said in the status line");
	/* PUT OFF AND DISMISSED, sec 1665, as the host's notification asks. */
	CHECK(!w.put_off_alarm(id, 600) && w.status().contains(QStringLiteral("no alarm")),
	      "an event with no alarm has none to put off, and says so");
	w.findChild<QPlainTextEdit *>()->setPlainText(
	        QStringLiteral("start: 20300101T120000Z\nalarm: ACTION:DISPLAY\\nTRIGGER:-PT15M"));
	CHECK(w.save(), "fixture: given an alarm");
	CHECK(w.put_off_alarm(id, 600) && w.status() == QStringLiteral("Alarm put off 10 minutes."),
	      "put off ten minutes, said");
	CHECK(w.open_note(id) && w.body_text().contains(QStringLiteral("ACKNOWLEDGED:"))
	              && w.body_text().contains(QStringLiteral("RELTYPE=SNOOZE")),
	      "the alarm acknowledged and a snooze beside it");
	CHECK(w.put_off_alarm(id, 0) && w.status() == QStringLiteral("Alarm dismissed."), "dismissed, said");
	CHECK(!w.put_off_alarm(QStringLiteral("cafe"), 60) && !w.put_off_alarm(id, -1), "no id, or no time, refused");
}

/* A TASK MARKED DONE, and not again, sec 1641. */
static void test_a_task_is_marked_done(void)
{
	QPushButton *done;

	setup();
	fzn_notebook_view w(node_ask, nullptr);

	CHECK(w.new_task(QStringLiteral("Rent")), "fixture: a task");
	done = w.findChild<QPushButton *>(QStringLiteral("task_done"));
	CHECK(done && done->isVisibleTo(&w) && done->text() == QStringLiteral("Mark done"), "a task offers Mark done");
	if (done)
		done->click();
	CHECK(w.body_text().contains(QStringLiteral("status: COMPLETED")) && w.body_text().contains(QStringLiteral("completed: "))
	              && done && done->text() == QStringLiteral("Mark not done"),
	      "done, and when, and the button turned round");
	if (done)
		done->click();
	CHECK(w.body_text().contains(QStringLiteral("status: NEEDS-ACTION"))
	              && !w.body_text().contains(QStringLiteral("completed: ")),
	      "not done again");
	CHECK(w.new_note(QStringLiteral("plain")) && done && !done->isVisibleTo(&w), "a note offers no Mark done");
}

static void test_the_trash_is_its_own_view(void)
{
	QString a, b;

	setup();
	fzn_notebook_view w(node_ask, nullptr);

	CHECK(w.new_note(QStringLiteral("keep")), "fixture: a note to keep");
	a = w.open_id();
	CHECK(w.new_note(QStringLiteral("bin")), "fixture: a note to bin");
	b = w.open_id();
	CHECK(w.trash() && w.open_id().isEmpty(), "the open note goes to the trash");
	w.refresh();
	CHECK(w.status() == QStringLiteral("Moved to the trash."), "where it went is said in the host's log alone");
	CHECK(w.open_note(a) && !w.status().contains(QStringLiteral("trash")), "and is said of the next note opened");
	CHECK(index_of(w.listed_ids(), b) < 0 && index_of(w.listed_ids(), a) >= 0,
	      "and leaves the notebook's list");
	/* WHAT ANOTHER MODE DOES IS NOT SHOWN, sec 1800: Restore and Empty
	 * trash with the trash, Trash and Move here outside it, Move here only
	 * with something cut, a file's two only with a file. */
	auto shown = [&w](const char *text) {
		for (QPushButton *p : w.findChildren<QPushButton *>())
			if (p->text() == QLatin1String(text) && p->isVisibleTo(&w))
				return true;
		return false;
	};
	CHECK(!shown("Restore") && !shown("Empty trash") && shown("Trash") && !shown("Move here")
	              && !shown("Fetch file") && !shown("Save file as..."),
	      "outside the trash its two buttons showed, Trash did not, or Move here or a file's showed with none");
	w.show_trash(true);
	CHECK(shown("Restore") && shown("Empty trash") && !shown("Trash") && !shown("Pin"),
	      "the trash shown did not bring its two buttons, or kept those of the notebook");
	CHECK(w.listed_ids() == QStringList{ b }, "the trash lists only what was trashed");
	CHECK(w.open_note(b) && w.restore(), "a trashed note is restored");
	CHECK(w.status() == QStringLiteral("Restored."), "and is not said to be");
	w.show_trash(false);
	w.show_trash(true);
	CHECK(w.status().contains(QStringLiteral("trash is empty")), "the trash does not say it is empty");
	w.show_trash(false);
	CHECK(index_of(w.listed_ids(), b) >= 0, "the restored note is back in the notebook");
	CHECK(w.open_note(b) && w.trash() && w.empty_trash(), "trashed again and emptied");
	w.show_trash(true);
	CHECK(w.list()->count() == 0, "with no other node to ask, it is gone at once");
}

/* NOTHING IS ERASED ON ONE CLICK, and no dialog asks: Empty trash opens a
 * bar under the trash row, and only its own Empty trash erases. New folder
 * asks the name in a row of its own. sec 529. */
static void test_erasing_and_naming_are_asked_inline(void)
{
	QString b;

	setup();
	fzn_notebook_view w(node_ask, nullptr);
	auto *empty = w.findChild<QPushButton *>(QStringLiteral("empty_trash"));
	auto *bar = w.findChild<QWidget *>(QStringLiteral("empty_trash_bar"));
	auto *confirm = w.findChild<QPushButton *>(QStringLiteral("empty_trash_confirm"));
	auto *cancel = w.findChild<QPushButton *>(QStringLiteral("empty_trash_cancel"));
	auto *folder = w.findChild<QPushButton *>(QStringLiteral("new_folder"));
	auto *row = w.findChild<QWidget *>(QStringLiteral("new_folder_row"));
	auto *name = w.findChild<QLineEdit *>(QStringLiteral("new_folder_name"));
	auto *create = w.findChild<QPushButton *>(QStringLiteral("new_folder_create"));

	CHECK(empty && bar && confirm && cancel && folder && row && name && create,
	      "fixture: the buttons and rows are there by name");
	if (!(empty && bar && confirm && cancel && folder && row && name && create))
		return;
	CHECK(bar->isHidden() && row->isHidden(), "neither row shows until asked for");
	CHECK(w.new_note(QStringLiteral("bin")) && !(b = w.open_id()).isEmpty() && w.trash(),
	      "fixture: a note in the trash");
	empty->click();
	w.show_trash(true);
	CHECK(!bar->isHidden() && w.listed_ids() == QStringList{ b },
	      "Empty trash opens the bar, and erases nothing yet");
	fzn_test_shot(&w, "notebook_view-empty-trash");
	{
		const QLabel *const question = bar->findChild<QLabel *>();

		w.resize(320, 640);
		w.show();
		QApplication::processEvents();
		CHECK(question && question->width() > 300, "the question of emptying the trash is squeezed beside its answers");
	}
	cancel->click();
	CHECK(bar->isHidden() && w.listed_ids() == QStringList{ b },
	      "Cancel closes it, the note still in the trash");
	empty->click();
	confirm->click();
	CHECK(bar->isHidden() && w.list()->count() == 0,
	      "and the bar's own Empty trash erases it");

	w.show_trash(false);
	folder->click();
	CHECK(!row->isHidden() && !create->isEnabled() && w.list()->count() == 0,
	      "New folder asks a name, makes nothing yet, and Create waits for one");
	name->setText(QStringLiteral("Trips"));
	CHECK(create->isEnabled(), "a name enables Create");
	create->click();
	CHECK(w.list()->count() == 1
	              && w.list()->item(0)->text().contains(QStringLiteral("Trips")),
	      "Create makes the folder by that name");
	CHECK(row->isHidden() && name->text().isEmpty(), "and the row goes, emptied");
}

static void test_sharing_is_warned_before_and_said_after(void)
{
	uint8_t carol[FZN_PUBKEY_LEN];
	QString note;
	QStringList log;

	setup();
	memset(carol, 0xc4, sizeof(carol));
	CHECK(fzn_contact_add(&OPS, carol, "carol", 5u, 1u) == FZN_CONTACT_OK,
	      "fixture: the contact carol");
	fzn_notebook_view w(node_ask, nullptr);

	w.set_log([&log](const QString &l) { log << l; });
	/* SHARING, ITS WARNING WITH IT, where there is something to share
	 * (sec 1705's second pass): nothing chosen, no row. */
	CHECK(w.warning().isEmpty() && w.findChild<QWidget *>(QStringLiteral("share_bar"))->isHidden()
	              && w.findChild<QWidget *>(QStringLiteral("history_bar"))->isHidden()
	              && w.findChild<QWidget *>(QStringLiteral("item_bar"))->isHidden(),
	      "sharing, history or a list's items offered with nothing chosen");
	CHECK(w.new_folder(QStringLiteral("trip")), "fixture: a folder");
	note = w.listed_ids().value(0);
	CHECK(w.open_note(note) && w.shared_with() == QStringLiteral("Not shared."),
	      "an unshared folder says so");
	CHECK(w.warning().contains(QStringLiteral("stays with them"))
	              && !w.findChild<QWidget *>(QStringLiteral("share_bar"))->isHidden()
	              && w.findChild<QWidget *>(QStringLiteral("item_bar"))->isHidden(),
	      "the un-share warning is not on screen before anybody shares, or a folder offered a list's items");
	CHECK(w.share_with(QStringLiteral("carol"))
	              && w.shared_with() == QStringLiteral("Shared with carol."),
	      "shared, and the widget says with whom");
	CHECK(!w.share_with(QStringLiteral("nobody")), "a name that is no contact is refused");
	CHECK(w.unshare_with(QStringLiteral("carol"))
	              && w.shared_with() == QStringLiteral("Not shared.")
	              && log.last().contains(QStringLiteral("stays with them")),
	      "unshared, and told again what stays");

	/* A GROUP, sec 626: offered as `@NAME` beside the contacts. And a
	 * contact the roster marks suspended, sec 489, not offered at all. */
	memset(carol, 0x9e, sizeof(carol));
	static fzn_group_t family;
	CHECK(group_make(&OPS, "family", 0x6fu, &family)
	              && fzn_contact_add(&OPS, carol, "gone", 4u, 1u) == FZN_CONTACT_OK,
	      "fixture: the group family, and the suspended contact gone");
	CHECK(w.open_note(note)
	              && w.share_targets()
	                         == QStringList({ QStringLiteral("carol"), QStringLiteral("@family") }),
	      "the share chooser offers the contact and then the group, and not the suspended "
	      "one");
	CHECK(w.share_with(QStringLiteral("@family"))
	              && w.shared_with().startsWith(QStringLiteral("Shared with @family (later members ")),
	      "shared with the group, and the widget says so by its name and what a later member "
	      "gets");
	/* WHAT A LATER MEMBER GETS, chosen, sec 986. */
	CHECK(w.share_with(QStringLiteral("@family"), 0)
	              && w.shared_with()
	                         == QStringLiteral("Shared with @family (later members get new notes "
	                                           "only)."),
	      "chosen as new notes only, it is said so");
	CHECK(w.share_with(QStringLiteral("@family"), 1)
	              && w.shared_with()
	                         == QStringLiteral("Shared with @family (later members get earlier "
	                                           "notes)."),
	      "and chosen again as earlier notes too");
	CHECK(w.unshare_with(QStringLiteral("@family"))
	              && w.shared_with() == QStringLiteral("Not shared."),
	      "and unshared");
}

/* A LIST ANOTHER SHARES IS TICKED AND ADDED TO, sec 2195, what waits for their device said, and
 * what did not stay. */
static void test_anothers_list_is_ticked_and_added_to(void)
{
	uint8_t carol[FZN_PUBKEY_LEN], id[FZN_TREE_ID_LEN], wrap[FZN_NOTE_WRAP_KEY_LEN], key[FZN_PUBKEY_LEN], whose[FZN_PUBKEY_LEN];
	static uint8_t record[FZN_RECORD_MAX_LEN], request[FZN_NODE_NOTES_ASK_MAX];
	fzn_notes_received_t seam;
	fzn_persist_ops_t ops;
	fzn_notes_store_t tree;
	QString list;
	size_t len = 0;
	int wrote = 0, i;

	setup();
	memset(carol, 0xc4, sizeof(carol));
	{
		fzn_notebook_view own(node_ask, nullptr);

		CHECK(own.new_list(QStringLiteral("Food")) && own.add_item(QStringLiteral("milk")) && own.add_item(QStringLiteral("eggs")),
		      "fixture: her list");
		list = own.open_id();
	}
	for (i = 0; i < (int)FZN_TREE_ID_LEN; i++)
		id[i] = (uint8_t)list.mid(2 * i, 2).toUInt(nullptr, 16);
	CHECK(fzn_notes_get(&notes.store, id, SELF, record, sizeof(record), &len) == FZN_NOTES_OK
	              && fzn_notes_wrap_get(&notes.store, id, wrap) == FZN_NOTES_OK,
	      "fixture: as her device sends it");
	setup();
	CHECK(fzn_contact_add(&OPS, carol, "carol", 5u, 1u) == FZN_CONTACT_OK
	              && fzn_notes_received_ops(&seam, &OPS, &HASH, carol, &ops) == FZN_NOTES_OK
	              && fzn_notes_store_init(&tree, &ops, &HASH) == FZN_NOTES_OK
	              && fzn_notes_put(&tree, record, len, notes.author.policy, &SIGN, &wrote, nullptr) == FZN_NOTES_OK
	              && fzn_notes_wrap_put(&tree, id, wrap) == FZN_NOTES_OK,
	      "fixture: held here as hers");
	received = "ok 1 carol,127.0.0.1,7000";
	for (int binary = 0; binary < 2; binary++) {
		fzn_notebook_view w(node_ask, nullptr);
		auto *words = w.findChild<QLineEdit *>(QStringLiteral("item_text"));
		auto *said = w.findChild<QLabel *>(QStringLiteral("item_said"));

		if (!said) {
			CHECK(0, "a list says nothing of what waits under it");
			break;
		}
		if (binary)
			w.answer_binary(node_binary, nullptr);
		CHECK(w.open_tree(QStringLiteral("carol")) && w.open_note(list) && w.body_text() == QStringLiteral("[ ] milk\n[ ] eggs"),
		      "fixture: her list open");
		CHECK(!w.editable() && words && words->isEnabled() && words->isVisibleTo(&w), "her list has no field to add an item in");
		CHECK(!w.remove_item(0) && !w.change_item(0, QStringLiteral("oat milk")), "an item of hers was changed or taken out");
		CHECK(w.toggle_item(1) && w.add_item(QStringLiteral("bread")) && w.body_text() == QStringLiteral("[ ] milk\n[x] eggs\n[ ] bread"),
		      "her list was not ticked and added to");
		CHECK(said->text() == QStringLiteral("2 change(s) of yours wait(s) for a device of carol to answer."),
		      "what waits for her device is not said");
		/* WHERE THE PERSON IS, who has scrolled a phone down to the list. */
		CHECK(said->isVisibleTo(&w) && said->parentWidget()->layout()->indexOf(said)
		              == said->parentWidget()->layout()->indexOf(w.findChild<QPlainTextEdit *>()) + 1,
		      "what waits is said away from the list it is of");
		/* REFUSED THERE, or changed again since: said once, by name. */
		while (fzn_node_notes_ask_next(&notes, 0u, key, whose, request, sizeof(request), &len))
			fzn_node_notes_asked(&notes, key, 0, 1u);
		w.refresh();
		CHECK(w.body_text() == QStringLiteral("[ ] milk\n[ ] eggs")
		              && said->text().startsWith(QStringLiteral("Not as you left it: ")) && said->text().contains(QStringLiteral("eggs"))
		              && said->text().contains(QStringLiteral("bread")) && said->text().contains(QStringLiteral("carol")),
		      "a tick that did not stay went without a word");
		w.refresh();
		CHECK(said->isVisibleTo(&w) && said->text().startsWith(QStringLiteral("Not as you left it: ")),
		      "that a tick did not stay was gone at the next look");
		/* TAKEN THERE: nothing waits, and nothing is said to. */
		CHECK(w.toggle_item(1) && said->text().startsWith(QStringLiteral("1 change")), "fixture: ticked again");
		CHECK(w.toggle_item(1), "fixture: and taken back");
		w.refresh();
		CHECK(w.open_tree(QStringLiteral("carol")) && !said->isVisibleTo(&w), "what waited is said with no list open");
	}
	received = NULL;
}

static void test_a_shared_tree_reads_and_cannot_be_written(void)
{
	uint8_t carol[FZN_PUBKEY_LEN], gid[FZN_TREE_ID_LEN];
	uint8_t record[FZN_RECORD_MAX_LEN];
	fzn_notes_received_t seam;
	fzn_persist_ops_t ops;
	fzn_notes_store_t tree;
	QString f, g;
	size_t len = 0;
	int wrote = 0, i;

	setup();
	memset(carol, 0xc4, sizeof(carol));
	CHECK(fzn_contact_add(&OPS, carol, "carol", 5u, 1u) == FZN_CONTACT_OK,
	      "fixture: the contact carol");
	{
		fzn_notebook_view own(node_ask, nullptr);

		CHECK(own.new_folder(QStringLiteral("hers")), "fixture: F");
		f = own.listed_ids().value(0);
		CHECK(own.descend(f, QStringLiteral("hers")) && own.new_note(QStringLiteral("shared")),
		      "fixture: G under F");
		g = own.open_id();
	}
	/* G INTO CAROL'S TREE, as a pull of a share of G would file it. */
	for (i = 0; i < (int)FZN_TREE_ID_LEN; i++)
		gid[i] = (uint8_t)g.mid(2 * i, 2).toUInt(nullptr, 16);
	CHECK(fzn_notes_received_ops(&seam, &OPS, &HASH, carol, &ops) == FZN_NOTES_OK
	              && fzn_notes_store_init(&tree, &ops, &HASH) == FZN_NOTES_OK
	              && fzn_notes_get(&notes.store, gid, SELF, record, sizeof(record), &len)
	                         == FZN_NOTES_OK
	              && fzn_notes_put(&tree, record, len, notes.author.policy, &SIGN, &wrote,
	                               nullptr)
	                         == FZN_NOTES_OK,
	      "fixture: G in carol's tree");
	/* AND ITS WRAP KEY, sec 520, as carol's node would give it. */
	{
		uint8_t key[FZN_NOTE_WRAP_KEY_LEN];

		CHECK(fzn_notes_wrap_get(&notes.store, gid, key) == FZN_NOTES_OK
		              && fzn_notes_wrap_put(&tree, gid, key) == FZN_NOTES_OK,
		      "fixture: G's wrap key in carol's tree");
	}
	received = "ok 1 carol,127.0.0.1,7000";
	fzn_notebook_view w(node_ask, nullptr);

	CHECK(w.tree_choices().count(QStringLiteral("Shared by carol")) == 1,
	      "carol is offered once, though both the received list and the sharers name her "
	      "(sec 988)");
	CHECK(w.open_tree(QStringLiteral("carol")), "carol's tree opens");
	CHECK(w.listed_ids() == QStringList{ g }, "its top is what she shared, not this user's F");
	CHECK(w.open_note(g) && w.title_text() == QStringLiteral("shared"), "the note reads");
	CHECK(!w.editable() && w.warning().isEmpty(), "and nothing in carol's tree is editable");
	CHECK(!w.new_note(QStringLiteral("x")) && !w.save() && !w.trash()
	              && !w.share_with(QStringLiteral("carol")),
	      "no action writes to it");
	CHECK(w.open_tree(QString()) && index_of(w.listed_ids(), f) >= 0
	              && index_of(w.listed_ids(), g) < 0,
	      "back in this user's own tree, F is at the top again");
	/* A GROUP'S NOTEBOOK, sec 988: a member who shared with a group and is no
	 * contact here, and a removed one, offered by key. */
	canned_line = "list sharer 0";
	canned_reply = "ok 2 0 ab12cd34ef,group,@family 99887766aa,gone,-";
	CHECK(w.open_tree(QString())
	              && w.tree_choices().contains(QStringLiteral("Shared in @family by ab12cd34"))
	              && w.tree_choices().contains(
	                         QStringLiteral("Shared by a removed contact, 99887766")),
	      "a group member's tree and a removed contact's are offered");
	canned_line = canned_reply = NULL;
}

/* `press` clicked, its menu's action `nth` taken, and `file` chosen in the dialog that comes
 * once `meanwhile` has gone on behind it. */
template <typename act> static bool chosen_in(QPushButton *press, int nth, const QString &file, act meanwhile)
{
	bool met = false;

	fzn_menu_set_exec([nth](QMenu *menu, QWidget *, const QPoint &) { return menu->actions().value(nth); });
	QTimer::singleShot(200, press, [&]() {
		auto *d = qobject_cast<QFileDialog *>(QApplication::activeModalWidget());

		if (!d)
			return;
		met = true;
		meanwhile();
		if (auto *typed = d->findChild<QLineEdit *>(QStringLiteral("fileNameEdit")))
			typed->setText(file);
		static_cast<QDialog *>(d)->accept();
	});
	press->click();
	fzn_menu_set_exec(nullptr);
	return met;
}

static void test_an_export_is_imported_into_the_open_folder(void)
{
	static const char ics[] = "BEGIN:VCALENDAR\r\nBEGIN:VJOURNAL\r\nSUMMARY:knote\r\n"
	                          "CREATED:20231114T221320Z\r\nEND:VJOURNAL\r\nEND:VCALENDAR\r\n";
	char path[64];
	QStringList log;
	FILE *f;

	setup();
	fzn_notebook_view w(node_ask, nullptr);

	w.set_log([&log](const QString &l) { log << l; });
	snprintf(path, sizeof(path), "/tmp/fzn-view-import-%ld.ics", (long)getpid());
	f = fopen(path, "wb");
	CHECK(f && fwrite(ics, 1u, sizeof(ics) - 1u, f) == sizeof(ics) - 1u, "fixture: a calendar");
	if (f)
		(void)fclose(f);
	CHECK(w.new_folder(QStringLiteral("old")), "fixture: a folder");
	CHECK(w.descend(w.listed_ids().value(0), QStringLiteral("old")), "fixture: opened");
	CHECK(settled(w, w.import_file(QString::fromLatin1(path))) && w.list()->count() == 1
	              && w.list()->item(0)->text() == QStringLiteral("knote"),
	      "the calendar's note lands in the open folder");
	CHECK(log.last() == QStringLiteral("Imported 1 note; 0 were here already."),
	      "and the log says how many");
	CHECK(settled(w, w.import_file(QString::fromLatin1(path)))
	              && log.last() == QStringLiteral("Imported 0 notes; 1 was here already."),
	      "a second import is recognised");
	/* THE FOLDER OPEN WHEN IT WAS ASKED FOR, sec 2209, though the view shows another by the
	 * time the file is chosen; and so out of it. */
	{
		static const char two[] = "BEGIN:VCALENDAR\r\nBEGIN:VJOURNAL\r\nSUMMARY:second\r\n"
		                          "CREATED:20231115T221320Z\r\nEND:VJOURNAL\r\nEND:VCALENDAR\r\n";
		QTemporaryDir dir;
		QFile in(dir.filePath(QStringLiteral("two.ics")));
		const auto of = [&w](const char *words) {
			for (QPushButton *b : w.findChildren<QPushButton *>())
				if (b->text() == QLatin1String(words))
					return b;
			return static_cast<QPushButton *>(nullptr);
		};
		const auto leaves = [&w]() { (void)w.ascend(); };
		QPushButton *in_button = of("Import"), *out_button = of("Export");

		CHECK(in_button && out_button && in.open(QIODevice::WriteOnly) && in.write(two) > 0 && dir.isValid(), "fixture");
		in.close();
		if (!in_button || !out_button)
			return;
		CHECK(chosen_in(in_button, 0, in.fileName(), leaves) && settled(w, w.working()), "fixture: a file chosen to import");
		CHECK(w.list()->count() == 1 && w.descend(w.listed_ids().value(0), QStringLiteral("old")) && w.list()->count() == 2,
		      "a file imported went into the folder opened behind the dialog");
		CHECK(chosen_in(out_button, 0, dir.path(), leaves) && settled(w, w.working()), "fixture: a place chosen to export to");
		CHECK(QFile::exists(dir.filePath(QStringLiteral("old"))), "the folder opened behind the dialog was exported");
		CHECK(w.descend(w.listed_ids().value(0), QStringLiteral("old")), "fixture: in it again");
	}
	/* BEGUN, AND REFUSED BY THE NODE when its first page is read (sec
	 * 1710): said, nothing imported. */
	CHECK(settled(w, w.import_file(QStringLiteral("/nonexistent.ics"))) && log.last().startsWith("Nothing"),
	      "a path that is not there is said");

	/* REFUSED, AND PENDING OF THEM, sec 578: a canned reply, since a note
	 * whose content has not arrived needs a second host. */
	imported = "ok 1 0 0 2 1 0 0 0 unparsed,bad%20one pending,waiting";
	CHECK(settled(w, w.import_file(QString::fromLatin1(path))) && log.size() >= 3
	              && log[log.size() - 2] == QStringLiteral("2 could not be imported: bad one (not readable), "
	                                                     "waiting (content not here yet)")
	              && log.last() == QStringLiteral("1 of them match notes whose content has not "
	                                              "arrived here yet; import the same file again "
	                                              "once it has."),
	      "the refused are named, and the pending among them told to import again");
	imported = "ok 0 0 0 1 0 0 0 0 too-long,bad";
	CHECK(settled(w, w.import_file(QString::fromLatin1(path)))
	              && log.last() == QStringLiteral("1 could not be imported: bad (too long)")
	              && w.status().contains(log.last()) && w.status().startsWith(QStringLiteral("Imported ")),
	      "with none pending, nothing more is said");
	/* ONE HELD THAT CANNOT BE READ, sec 2440: none refused, and named by its day, once. */
	imported = "ok 2 0 0 0 0 0 0 256 unread,2026-10-10";
	imported_next = "ok 1 0 0 0 0 0 0 0 unread,2026-10-10";
	CHECK(settled(w, w.import_file(QString::fromLatin1(path)))
	              && log.last().startsWith(QStringLiteral("Kept here since 2026-10-10 and not readable")),
	      "a card that cannot be read is not named beside those imported");
	/* TWO PAGES, sec 991: summed, the refused of both named. */
	imported = "ok 200 50 0 1 0 2 0 256 unparsed,first";
	imported_next = "ok 30 0 0 1 0 0 0 0 too-long,second";
	CHECK(settled(w, w.import_file(QString::fromLatin1(path))) && log.size() >= 3
	              && log[log.size() - 3] == QStringLiteral("Imported 230 notes; 50 were here already.")
	              && log[log.size() - 2]
	                         == QStringLiteral("2 could not be imported: first (not readable), "
	                                           "second (too long)"),
	      "an import of two pages is said as one, its counts summed");
	importing_view = &w;
	said_between.clear();
	{
		CHECK(settled(w, w.import_file(QString::fromLatin1(path))) && said_between == "Importing: 251 read so far..."
		              && !w.status().startsWith("Importing"),
		      "between pages the import said nothing of how far it had got, or left it said");
	}
	importing_view = nullptr;
	imported_next = NULL;
	imported = "ok 2 0 0 0 0 1 0 0";
	CHECK(settled(w, w.import_file(QString::fromLatin1(path)))
	              && log.last() == QStringLiteral("1 imported note had files that could not be brought "
	                                              "across; they are still in the export."),
	      "notes whose files stayed in the export are said (sec 985)");
	/* A LATER REVISION, sec 1659, over two pages, summed and said. */
	imported = "ok 0 1 0 0 0 0 1 256";
	imported_next = "ok 0 0 0 0 0 0 2 0";
	CHECK(settled(w, w.import_file(QString::fromLatin1(path))) && log.size() >= 2
	              && log[log.size() - 2] == QStringLiteral("Imported 0 notes; 1 was here already.")
	              && log.last() == QStringLiteral("3 held items were replaced by a later revision in "
	                                              "the file; the earlier one is kept in each item's "
	                                              "history."),
	      "items replaced by a later revision are said, their count summed");
	imported_next = NULL;
	imported = NULL;
	/* AS MANY PAGES AS IT TAKES, sec 2044: pages end by their time (sec 2013),
	 * so a large export is thousands of them. At 4096 the import was said
	 * "Imported 4096 notes" and the rest never read. */
	imported_pages = 5000ul;
	CHECK(settled(w, w.import_file(QString::fromLatin1(path))) && !log.isEmpty()
	              && log.last() == QStringLiteral("Imported 5000 notes; 0 were here already."),
	      "an import of 5000 pages was not followed to its end");
	if (failures && !log.isEmpty())
		fprintf(stderr, "    [%s]\n", log.last().toUtf8().constData());
	/* AND A NODE THAT DOES NOT MOVE ON is said, not taken for the end. */
	imported_stuck = 1;
	CHECK(settled(w, w.import_file(QString::fromLatin1(path))) && log.size() >= 2
	              && log[log.size() - 2] == QStringLiteral("Imported 2 notes; 0 were here already.")
	              && log.last().startsWith(QStringLiteral("The import stopped at entry 1: the node did not move on")),
	      "a node naming the page it was asked from again was not said");
	if (failures)
		for (const QString &l : log.mid(log.size() > 3 ? log.size() - 3 : 0))
			fprintf(stderr, "    [%s]\n", l.toUtf8().constData());
	imported_stuck = 0;
	imported_pages = 0ul;
	(void)unlink(path);
}

static void test_a_checklist_is_lines_ticked_one_at_a_time(void)
{
	setup();
	fzn_notebook_view w(node_ask, nullptr);

	CHECK(w.new_list(QStringLiteral("shopping")) && w.title_text() == QStringLiteral("shopping"),
	      "a checklist is made and opened");
	CHECK(!w.findChild<QWidget *>(QStringLiteral("item_bar"))->isHidden()
	              && !w.findChild<QWidget *>(QStringLiteral("history_bar"))->isHidden(),
	      "an open checklist did not offer its items, or its history");
	CHECK(w.add_item(QStringLiteral("milk, two pints")) && w.add_item(QStringLiteral("eggs")),
	      "two items are added");
	CHECK(w.body_text() == QStringLiteral("[ ] milk, two pints\n[ ] eggs"),
	      "the body shows them as lines, unticked, the comma and spaces intact");
	CHECK(w.toggle_item(1) && w.body_text() == QStringLiteral("[ ] milk, two pints\n[x] eggs"),
	      "the second is ticked");
	/* IN BINARY, sec 1202: the items come with the note's text, so no
	 * `items` page is asked, and a tick still lands on the item shown. */
	w.answer_binary(node_binary, nullptr);
	items_asked = 0;
	get_note_asked = 0;
	CHECK(w.open_note(w.open_id()) && w.body_text() == QStringLiteral("[ ] milk, two pints\n[x] eggs")
	              && !items_asked && !get_note_asked,
	      "a checklist read in binary was not its items, or its items were asked again");
	CHECK(w.toggle_item(0) && w.body_text() == QStringLiteral("[x] milk, two pints\n[x] eggs")
	              && w.toggle_item(0) && !items_asked,
	      "a tick over the binary read did not land on the item shown");
	w.answer_binary(nullptr, nullptr);
	CHECK(w.toggle_item(1) && w.body_text().endsWith(QStringLiteral("[ ] eggs")),
	      "and unticked");
	CHECK(!w.toggle_item(2) && !w.toggle_item(-1), "an item that is not there is not toggled");
	CHECK(w.save() && w.open_note(w.open_id())
	              && w.body_text() == QStringLiteral("[ ] milk, two pints\n[ ] eggs"),
	      "saving a list keeps its items, rather than writing the lines back as text -- "
	      "read back from the node, not from the screen");
	CHECK(w.remove_item(0) && w.body_text() == QStringLiteral("[ ] eggs"),
	      "the first item is removed and the second moves up, sec 453");
	CHECK(!w.remove_item(1) && !w.remove_item(-1), "an item that is not there is not removed");
	CHECK(w.open_note(w.open_id()) && w.body_text() == QStringLiteral("[ ] eggs"),
	      "and the node holds one item, read back from it");
	CHECK(w.new_note(QStringLiteral("plain")) && !w.add_item(QStringLiteral("x"))
	              && !w.remove_item(0),
	      "a note that is no list takes no items and loses none");
}

static void enter_key(QWidget *w)
{
	QKeyEvent down(QEvent::KeyPress, Qt::Key_Return, Qt::NoModifier, QStringLiteral("\r"));
	QKeyEvent up(QEvent::KeyRelease, Qt::Key_Return, Qt::NoModifier);

	QApplication::sendEvent(w, &down);
	QApplication::sendEvent(w, &up);
}

static void click_at(QWidget *w, const QPoint &at)
{
	QMouseEvent down(QEvent::MouseButtonPress, at, w->mapToGlobal(at), Qt::LeftButton, Qt::LeftButton, Qt::NoModifier);
	QMouseEvent up(QEvent::MouseButtonRelease, at, w->mapToGlobal(at), Qt::LeftButton, Qt::NoButton, Qt::NoModifier);

	QApplication::sendEvent(w, &down);
	QApplication::sendEvent(w, &up);
	QCoreApplication::processEvents();
}

/* A LIST IS TICKED WHERE ITS BOX IS, sec 2195, and typed into with Enter: the
 * one way was a line chosen and a button under it, a box pressed did nothing,
 * Enter did nothing, and an item's words could not be changed. */
static void test_a_checklist_is_used_as_one(void)
{
	char reply[4096];

	setup();
	fzn_notebook_view w(node_ask, nullptr);
	auto *body = w.findChild<QPlainTextEdit *>();
	QLineEdit *field = nullptr;
	auto *change = w.findChild<QPushButton *>(QStringLiteral("change_item"));

	for (QLineEdit *e : w.findChildren<QLineEdit *>())
		if (e->accessibleName() == QStringLiteral("New item"))
			field = e;
	CHECK(body && field && change && w.new_list(QStringLiteral("shopping")), "fixture: a list");
	if (!body || !field || !change)
		return;
	w.resize(500, 700);
	w.show();
	for (const char *word : { "milk", "eggs", "rye bread" }) {
		field->setText(QString::fromLatin1(word));
		enter_key(field);
	}
	CHECK(w.body_text() == QStringLiteral("[ ] milk\n[ ] eggs\n[ ] rye bread") && field->text().isEmpty(),
	      "Enter in New item added nothing");
	auto press = [&body](int line, int letter) {
		QTextCursor at(body->document()->findBlockByNumber(line));

		at.movePosition(QTextCursor::NextCharacter, QTextCursor::MoveAnchor, letter);
		click_at(body->viewport(), body->cursorRect(at).center());
	};
	press(1, 1);
	CHECK(w.body_text() == QStringLiteral("[ ] milk\n[x] eggs\n[ ] rye bread"), "a box pressed was not ticked");
	press(1, 1);
	CHECK(w.body_text().contains(QStringLiteral("[ ] eggs")), "or not unticked");
	press(2, 8);
	click_at(body->viewport(), QPoint(6, body->viewport()->height() - 4));
	CHECK(!w.body_text().contains(QStringLiteral("[x]")), "an item's words pressed, or no item, ticked one");
	/* ONE IN HEBREW, sec 2370, whose box is at the right. */
	CHECK(w.change_item(2, QString::fromUtf8("לחם שיפון")), "fixture: an item in Hebrew");
	press(2, 8);
	CHECK(!w.body_text().contains(QStringLiteral("[x]")), "the words of an item in Hebrew pressed ticked it");
	press(2, 1);
	CHECK(w.body_text().endsWith(QString::fromUtf8("[x] לחם שיפון")), "the box of an item in Hebrew pressed was not ticked");
	press(2, 1);
	CHECK(w.change_item(2, QStringLiteral("rye bread")), "fixture: as it was");
	/* THE ITEM MEANT, where another device took one out before it. */
	node_ask(nullptr, ("remove item " + w.open_id() + " 0").toUtf8().constData(), reply, sizeof(reply));
	CHECK(w.toggle_item(1) && w.body_text() == QStringLiteral("[x] eggs\n[ ] rye bread"),
	      "another item than the one shown was ticked");
	node_ask(nullptr, ("remove item " + w.open_id() + " 0").toUtf8().constData(), reply, sizeof(reply));
	CHECK(!w.remove_item(0) && w.body_text() == QStringLiteral("[ ] rye bread")
	              && w.status().contains(QStringLiteral("no longer in this list")),
	      "another item than the one shown was removed");
	/* ITS WORDS CHANGED, the tick kept. */
	CHECK(w.toggle_item(0), "fixture: ticked");
	body->setTextCursor(QTextCursor(body->document()));
	change->click();
	CHECK(field->text() == QStringLiteral("rye bread"), "Change item did not take the item's words");
	field->setText(QStringLiteral("rye bread, two"));
	enter_key(field);
	CHECK(w.body_text() == QStringLiteral("[x] rye bread, two") && field->text().isEmpty(),
	      "an item's words were not changed, or its tick went");
	field->setText(QStringLiteral("salt"));
	enter_key(field);
	CHECK(w.body_text() == QStringLiteral("[x] rye bread, two\n[ ] salt"), "the next words were not a new item");
	/* THE LIST READ AGAIN WHILE THE WORDS ARE WRITTEN, sec 2209, another device having taken
	 * out the item before: the words are for the item they were begun for, and for none. */
	for (const char *word : { "flour", "yeast" }) {
		field->setText(QString::fromLatin1(word));
		enter_key(field);
	}
	body->setTextCursor(QTextCursor(body->document()->findBlockByNumber(2)));
	change->click();
	field->setText(QStringLiteral("rye flour"));
	node_ask(nullptr, ("remove item " + w.open_id() + " 1").toUtf8().constData(), reply, sizeof(reply));
	w.refresh();
	enter_key(field);
	CHECK(w.body_text() == QStringLiteral("[x] rye bread, two\n[ ] rye flour\n[ ] yeast"),
	      "an item's words, begun before the list was read again, went over another item");
	body->setTextCursor(QTextCursor(body->document()->findBlockByNumber(1)));
	change->click();
	field->setText(QStringLiteral("spelt flour"));
	node_ask(nullptr, ("remove item " + w.open_id() + " 1").toUtf8().constData(), reply, sizeof(reply));
	w.refresh();
	enter_key(field);
	CHECK(w.body_text() == QStringLiteral("[x] rye bread, two\n[ ] yeast")
	              && w.status().contains(QStringLiteral("no longer in this list")) && field->text() == QStringLiteral("spelt flour"),
	      "an item's words went over another once it was gone, or were lost");
	body->setTextCursor(QTextCursor(body->document()));
	change->click();
	field->clear();
	field->setText(QStringLiteral("rye bread, two"));
	enter_key(field);
	node_ask(nullptr, ("remove item " + w.open_id() + " 1").toUtf8().constData(), reply, sizeof(reply));
	w.refresh();
	field->setText(QStringLiteral("salt"));
	enter_key(field);
	CHECK(w.body_text() == QStringLiteral("[x] rye bread, two\n[ ] salt"), "fixture: as before");
	/* AND IN BINARY, as a host's socket is asked. */
	w.answer_binary(node_binary, nullptr);
	CHECK(w.change_item(1, QStringLiteral("sea salt")) && w.body_text().endsWith(QStringLiteral("[ ] sea salt")),
	      "an item's words were not changed in binary");
	w.answer_binary(nullptr, nullptr);
}

/* MOVING, sec 453: cut, open the folder, move it there. */
/* OPENED FROM ELSEWHERE, sec 1663 (fuzzypickles, 20261204T0355Z): the
 * list goes to the note's folder with its row chosen, and the editor is
 * scrolled into view in the host's scroller. */
static void test_a_note_opened_by_id_is_shown_in_its_folder(void)
{
	setup();
	auto *scroller = new QScrollArea;
	auto *w = new fzn_notebook_view(node_ask, nullptr);
	QString lunch, deep;
	QListWidget *list = w->findChild<QListWidget *>();
	/* Into a folder as a person goes: its row tapped. */
	auto enter = [&list](const QString &shown) {
		const QList<QListWidgetItem *> rows = list ? list->findItems(shown, Qt::MatchExactly) : QList<QListWidgetItem *>();

		if (!rows.isEmpty())
			Q_EMIT list->itemClicked(rows.first());
		return !rows.isEmpty();
	};

	scroller->setWidget(w);
	scroller->setWidgetResizable(false);
	w->resize(360, 2400);
	scroller->resize(360, 640);
	scroller->show();
	CHECK(w->new_folder(QStringLiteral("Calendar")) && enter(QStringLiteral("Calendar/"))
	              && w->new_note(QStringLiteral("Lunch with Ada")),
	      "fixture: a note in a folder");
	lunch = w->open_id();
	CHECK(w->new_folder(QStringLiteral("Older")) && enter(QStringLiteral("Older/"))
	              && w->new_note(QStringLiteral("Deep one")),
	      "fixture: one deeper");
	deep = w->open_id();
	while (w->ascend())
		;
	CHECK(w->location() == QStringLiteral("/"), "fixture: back at the top");
	scroller->verticalScrollBar()->setValue(0);
	CHECK(w->open_note(lunch) && w->location() == QStringLiteral("Calendar") && w->open_id() == lunch
	              && w->title_text() == QStringLiteral("Lunch with Ada"),
	      "a note opened from elsewhere did not take the list to its folder");
	CHECK(list && list->currentItem() && list->currentItem()->text() == QStringLiteral("Lunch with Ada"),
	      "its row was not chosen");
	CHECK(scroller->verticalScrollBar()->value() > 0, "the editor was not scrolled into view in the host's scroller");
	CHECK(w->open_note(deep) && w->location() == QStringLiteral("Calendar / Older") && list
	              && list->currentItem() && list->currentItem()->text() == QStringLiteral("Deep one"),
	      "a note two folders down was not shown in its folder");
	CHECK(w->ascend() && w->location() == QStringLiteral("Calendar"), "up from there was not its parent");
	delete scroller;
}

/* ITS FOLDER NOT REACHED, sec 2036 (fuzzypickles, b2a90b8b): a read up the
 * folders refused, the list stayed in another folder and open_note said
 * true, so "New event" on a day made the event there. False now, the note
 * open, the list where it was, and said. */
static void test_a_note_whose_folder_is_not_reached_says_so(void)
{
	setup();
	fzn_notebook_view w(node_ask, nullptr);
	QListWidget *list = w.findChild<QListWidget *>();
	QString said, calendar, lunch;
	auto enter = [&list](const QString &shown) {
		const QList<QListWidgetItem *> rows = list ? list->findItems(shown, Qt::MatchExactly) : QList<QListWidgetItem *>();

		if (!rows.isEmpty())
			Q_EMIT list->itemClicked(rows.first());
		return !rows.isEmpty();
	};

	w.set_notice([&said](const QString &line) { said = line; });
	CHECK(w.new_folder(QStringLiteral("Calendar")) && w.new_folder(QStringLiteral("Plans")) && list,
	      "fixture: two folders");
	for (int i = 0; list && i < list->count(); i++)
		if (list->item(i)->text() == QStringLiteral("Calendar/"))
			calendar = w.listed_ids().value(i);
	CHECK(!calendar.isEmpty() && enter(QStringLiteral("Calendar/")) && w.new_note(QStringLiteral("Lunch with Ada")),
	      "fixture: a note in a folder");
	lunch = w.open_id();
	CHECK(w.ascend() && enter(QStringLiteral("Plans/")) && w.location() == QStringLiteral("Plans"),
	      "fixture: the list in the other folder");
	refused_note = calendar;
	said.clear();
	const bool opened = w.open_note(lunch);
	refused_note.clear();
	CHECK(!opened && w.open_id() == lunch && w.title_text() == QStringLiteral("Lunch with Ada")
	              && w.location() == QStringLiteral("Plans"),
	      "a note whose folder was not reached was said to be shown in its folder, or not opened");
	CHECK(said.contains(QStringLiteral("its folder could not be found"))
	              && said.contains(QStringLiteral("the store could not be read")) && said.contains(QStringLiteral("Plans")),
	      "a folder not reached was not said, with why and where the list is");
	CHECK(w.open_note(lunch) && w.location() == QStringLiteral("Calendar"), "once it answers, the note's folder was not shown");
}

static void test_a_note_is_cut_and_moved(void)
{
	QString folder, sub, note;
	QStringList log;

	setup();
	fzn_notebook_view w(node_ask, nullptr);

	w.set_log([&log](const QString &l) { log << l; });
	CHECK(w.new_folder(QStringLiteral("Recipes")) && w.new_note(QStringLiteral("Bread")),
	      "fixture: a folder and a note beside it");
	note = w.open_id();
	folder = w.listed_ids().value(0) == note ? w.listed_ids().value(1) : w.listed_ids().value(0);
	CHECK(!w.move_here(), "nothing cut, nothing moves");
	CHECK(w.cut() && w.cut_id() == note, "the note is cut");
	CHECK(w.descend(folder, QStringLiteral("Recipes")) && w.move_here()
	              && w.listed_ids() == QStringList{ note } && w.cut_id().isEmpty(),
	      "opened in the folder, it moves there and is listed there");
	CHECK(log.contains(QStringLiteral("Moved Bread to Recipes.")), "and the log says where");
	CHECK(w.ascend() && !w.listed_ids().contains(note), "it has left the top");

	/* A FOLDER NOT UNDER ITS OWN DESCENDANT: the node refuses, and nothing
	 * moves. */
	CHECK(w.descend(folder, QStringLiteral("Recipes")) && w.new_folder(QStringLiteral("Cakes")),
	      "fixture: a folder inside the folder");
	sub = w.listed_ids().value(0) == note ? w.listed_ids().value(1) : w.listed_ids().value(0);
	CHECK(w.ascend() && w.open_note(folder) && w.cut()
	              && w.descend(folder, QStringLiteral("Recipes"))
	              && w.descend(sub, QStringLiteral("Cakes")),
	      "fixture: the folder cut, and its own subfolder open");
	CHECK(!w.move_here() && w.cut_id() == folder
	              && log.last().startsWith(QStringLiteral("Not moved")),
	      "it is not moved under its own subfolder, and stays cut");
	CHECK(w.ascend() && w.ascend() && w.listed_ids().contains(folder),
	      "it is still at the top");
}

static void test_pinned_first_and_the_archive_apart(void)
{
	QString a, b, c;

	setup();
	fzn_notebook_view w(node_ask, nullptr);

	CHECK(w.new_note(QStringLiteral("first")) && w.new_note(QStringLiteral("second"))
	              && w.new_note(QStringLiteral("third")),
	      "fixture: three notes");
	a = w.listed_ids().value(0);
	b = w.listed_ids().value(1);
	c = w.listed_ids().value(2);
	CHECK(w.open_note(c) && w.pin(true), "the third is pinned");
	CHECK(w.listed_ids() == (QStringList{ c, a, b })
	              && w.list()->item(0)->text().startsWith(QStringLiteral("* ")),
	      "and is listed first, marked, the others in their order");
	CHECK(w.open_note(c) && w.pin(false) && w.listed_ids() == (QStringList{ a, b, c }),
	      "unpinned, it goes back to its place");
	CHECK(w.open_note(a) && w.archive(true) && w.open_id().isEmpty()
	              && w.listed_ids() == (QStringList{ b, c }),
	      "an archived note leaves the notebook's list");
	w.show_archived(true);
	CHECK(w.listed_ids() == QStringList{ a }, "and is the archive's");
	CHECK(w.open_note(a) && w.archive(false) && w.listed_ids().isEmpty()
	              && w.status() == QStringLiteral("Back from the archive."),
	      "brought back, it is in the archive still, or nothing says where it went");
	w.show_archived(false);
	CHECK(w.listed_ids().contains(a), "and the note is in the notebook again");
	CHECK(w.open_note(b) && w.trash(), "fixture: a note trashed");
	w.show_archived(true);
	CHECK(!w.listed_ids().contains(b), "a trashed note is not in the archive");
}

static void test_a_refresh_keeps_the_readers_place(void)
{
	int i, kept;

	setup();
	fzn_notebook_view w(node_ask, nullptr);

	w.resize(400, 300);
	for (i = 0; i < 40; i++)
		CHECK(w.new_note(QStringLiteral("note%1").arg(i)), "fixture: many notes");
	w.show();
	QApplication::processEvents();
	CHECK(w.open_note(w.listed_ids().value(39)), "fixture: the last note open");
	w.list()->verticalScrollBar()->setValue(0);
	kept = w.list()->verticalScrollBar()->value();
	w.refresh();
	CHECK(w.list()->verticalScrollBar()->maximum() > 0, "fixture: the list scrolls");
	CHECK(w.list()->verticalScrollBar()->value() == kept,
	      "a refresh leaves the reader where they were, not at the open note");
	w.hide();
}

/* A FOLDER OF THOUSANDS, sec 1006: every note listed -- 64 pages stopped at
 * 704, unsaid -- and a timed refresh reads the list again only when `get
 * notes`' stamp moved. */
static void test_a_large_folder_is_listed_whole_and_read_once(void)
{
	const int many = 800;
	unsigned before;
	int i;

	setup();
	notes.store.stamp = stamp_of_test;
	notes.store.stamp_ctx = nullptr;
	test_stamp = 1;
	fzn_notebook_view w(node_ask, nullptr);

	for (i = 0; i < many; i++)
		CHECK(w.new_note(QStringLiteral("n%1").arg(i)), "fixture: many notes");
	w.refresh();
	CHECK(w.listed_ids().size() == many, "a folder past 704 notes is listed whole");
	before = list_asks;
	w.refresh();
	CHECK(list_asks == before, "nothing moved: a refresh does not list the folder again");
	test_stamp++;
	w.refresh();
	CHECK(list_asks > before, "the stamp moved: it does");
	notes.store.stamp = nullptr;
}

/* AN EDIT NOT YET SAVED SURVIVES A REFRESH, sec 1003: fuzzypickles' window
 * refreshes the shown page every two seconds, and typing was thrown away
 * between keys. Where the node's copy changes under the edit it is said, and
 * the edit is still kept; saved, the next refresh has nothing to keep. */
static void test_a_refresh_keeps_an_unsaved_edit(void)
{
	char reply[4096];
	QString id;

	setup();
	fzn_notebook_view w(node_ask, nullptr);
	auto *title = w.findChild<QLineEdit *>(QStringLiteral("note_title"));
	auto *body = w.findChild<QPlainTextEdit *>();
	QTextCursor at;

	CHECK(title && body, "fixture: the title and text fields");
	if (!title || !body)
		return;
	CHECK(w.new_note(QStringLiteral("Shopping")), "fixture: a note");
	id = w.open_id();
	body->setPlainText(QStringLiteral("milk\n"));
	CHECK(w.save(), "fixture: its text saved");
	w.refresh();
	CHECK(w.body_text() == QStringLiteral("milk\n"), "a saved note reads back on a refresh");

	title->setText(QStringLiteral("Shopping, Saturday"));
	w.set_labels_text(QStringLiteral("home"));
	body->setPlainText(QStringLiteral("milk\neggs"));
	at = body->textCursor();
	at.setPosition(7);
	body->setTextCursor(at);
	w.refresh();
	CHECK(w.title_text() == QStringLiteral("Shopping, Saturday"), "a refresh keeps an unsaved title");
	CHECK(w.labels_text() == QStringLiteral("home"), "and unsaved labels");
	CHECK(w.body_text() == QStringLiteral("milk\neggs"), "and unsaved text");
	CHECK(body->textCursor().position() == 7, "the text not rewritten: the cursor where it was");
	CHECK(!w.status().contains(QStringLiteral("changed elsewhere")),
	      "nothing said while nothing changed underneath");

	node_ask(nullptr, ("set note " + id + " title Groceries").toUtf8().constData(), reply,
	         sizeof(reply));
	w.refresh();
	CHECK(w.title_text() == QStringLiteral("Shopping, Saturday"),
	      "changed underneath, the unsaved title is still kept");
	CHECK(w.status().contains(QStringLiteral("changed elsewhere")), "and the change is said");

	CHECK(w.save(), "the edit saved");
	w.refresh();
	CHECK(w.title_text() == QStringLiteral("Shopping, Saturday")
	              && w.body_text() == QStringLiteral("milk\neggs"),
	      "saved, it is what a refresh reads");
	node_ask(nullptr, ("set note " + id + " title Groceries").toUtf8().constData(), reply,
	         sizeof(reply));
	w.refresh();
	CHECK(w.title_text() == QStringLiteral("Groceries"),
	      "with nothing unsaved, a change elsewhere is shown");
}

/* AND THROUGH A CLOSED WINDOW, sec 1760: what is typed for a note not made, and
 * an edit of one that is. */
static void test_a_closed_window_loses_nothing_typed(void)
{
	QString made;

	setup();
	draft_rows.clear();
	{
		fzn_notebook_view w(node_ask, nullptr);
		auto *title = w.findChild<QLineEdit *>(QStringLiteral("note_title"));
		auto *body = w.findChild<QPlainTextEdit *>();

		w.refresh();
		CHECK(title && body && w.open_id().isEmpty(), "fixture: no note open");
		if (!title || !body)
			return;
		title->setText(QStringLiteral("Trip"));
		body->setPlainText(QStringLiteral("tent\nmap"));
	}
	{
		fzn_notebook_view w(node_ask, nullptr);
		auto *title = w.findChild<QLineEdit *>(QStringLiteral("note_title"));
		auto *body = w.findChild<QPlainTextEdit *>();

		w.refresh();
		CHECK(title->text() == QStringLiteral("Trip") && body->toPlainText() == QStringLiteral("tent\nmap"),
		      "a closed window lost a note being typed");
		for (QPushButton *b : w.findChildren<QPushButton *>())
			if (b->text() == QStringLiteral("New note"))
				b->click();
		made = w.open_id();
		CHECK(!made.isEmpty() && draft_rows.isEmpty(), "a note made is still kept as one to make");
		body->setPlainText(QStringLiteral("tent\nmap\nrope"));
	}
	{
		fzn_notebook_view w(node_ask, nullptr);

		w.refresh();
		CHECK(w.open_note(made) && w.body_text() == QStringLiteral("tent\nmap\nrope"),
		      "a closed window lost an edit of a note");
	}
	draft_rows.clear();
}

/* A NOTE TYPED BEFORE IT IS MADE, sec 1757: kept across the refresh a window
 * does every two seconds, across looking at another note, and made by New
 * note; refused, still there. */
static void test_a_note_typed_before_it_is_made_is_kept(void)
{
	QString other;

	setup();
	fzn_notebook_view w(node_ask, nullptr);
	auto *title = w.findChild<QLineEdit *>(QStringLiteral("note_title"));
	auto *body = w.findChild<QPlainTextEdit *>();
	QPushButton *make = nullptr, *task = nullptr;
	QTextCursor at;

	for (QPushButton *b : w.findChildren<QPushButton *>()) {
		if (b->text() == QStringLiteral("New note"))
			make = b;
		if (b->text() == QStringLiteral("New task"))
			task = b;
	}
	CHECK(title && body && make && task, "fixture: the fields and the buttons");
	if (!title || !body || !make || !task)
		return;
	CHECK(w.new_note(QStringLiteral("Other")) && !(other = w.open_id()).isEmpty() && w.trash(),
	      "fixture: no note open");
	w.refresh();
	CHECK(w.open_id().isEmpty() && title->text().isEmpty() && body->toPlainText().isEmpty() && !title->isReadOnly()
	              && !body->isReadOnly(),
	      "fixture: empty fields that take typing");
	title->setText(QStringLiteral("Groceries"));
	body->setPlainText(QStringLiteral("milk\neggs"));
	at = body->textCursor();
	at.setPosition(6);
	body->setTextCursor(at);
	w.refresh();
	w.refresh();
	CHECK(title->text() == QStringLiteral("Groceries") && body->toPlainText() == QStringLiteral("milk\neggs"),
	      "a refresh threw away a note being typed");
	CHECK(body->textCursor().position() == 6, "or wrote it again under the cursor");
	make->click();
	CHECK(!w.open_id().isEmpty() && w.title_text() == QStringLiteral("Groceries")
	              && w.body_text() == QStringLiteral("milk\neggs"),
	      "New note did not take what was typed");
	other = w.open_id();
	w.refresh();
	CHECK(w.body_text() == QStringLiteral("milk\neggs"), "its text was not saved");
	CHECK(w.trash() && title->text().isEmpty() && body->toPlainText().isEmpty(),
	      "a note made left its words for the next one");
	/* LOOKING AT ANOTHER NOTE leaves the one being typed. */
	CHECK(w.new_note(QStringLiteral("Read me")), "fixture: a note to look at");
	other = w.open_id();
	CHECK(w.trash(), "fixture: none open");
	title->setText(QStringLiteral("Half a thought"));
	CHECK(w.new_note(QStringLiteral("Between")) && w.title_text() == QStringLiteral("Between") && w.trash()
	              && title->text() == QStringLiteral("Half a thought"),
	      "another note opened threw away the one being typed");
	/* AND A TASK TAKES THE TITLE. */
	task->click();
	CHECK(w.title_text() == QStringLiteral("Half a thought") && w.trash() && title->text().isEmpty(),
	      "New task did not take the title typed, or left it");
	/* NOTHING TYPED: as it was. */
	make->click();
	CHECK(w.title_text() == QStringLiteral("Untitled") && w.body_text().isEmpty(), "New note with nothing typed");
}

/* NOT HERE YET, AND LABELLED, secs 514 and 522: a note whose blob has not
 * arrived is a row saying so, not an empty one; a labelled note shows its
 * labels on hover. */
static void test_a_pending_note_says_so_and_labels_show(void)
{
	static const uint8_t labels[] = { 'h', 'o', 'm', 'e', 0, 'w', 'o', 'r', 'k' };
	static const uint8_t top[FZN_TREE_ID_LEN] = { 0 };
	static uint8_t record[FZN_RECORD_MAX_LEN];
	uint8_t unseen[FZN_TREE_ID_LEN], seen[FZN_TREE_ID_LEN];
	fzn_note_blob_ref_t ref;
	fzn_tree_node_t node;
	fzn_record_t rec;
	fzn_note_t fields;
	size_t len = 0;
	int i, row = -1;

	setup();
	blob_stub_attach(&notes.author);
	chain_stub_attach(&notes.author);
	memset(&fields, 0, sizeof(fields));
	fields.title = (const uint8_t *)"never listed";
	fields.title_len = 12u;
	CHECK(fzn_notes_create(&notes.author, top, FZN_NOTE_TYPE_NOTE, &fields, 1u, unseen)
	              == FZN_NOTES_OK,
	      "fixture: a note never listed");
	fields.title = (const uint8_t *)"tagged";
	fields.title_len = 6u;
	fields.labels = labels;
	fields.labels_len = sizeof(labels);
	CHECK(fzn_notes_create(&notes.author, top, FZN_NOTE_TYPE_NOTE, &fields, 2u, seen)
	              == FZN_NOTES_OK,
	      "fixture: a labelled note");
	CHECK(fzn_notes_get(&notes.store, unseen, SELF, record, sizeof(record), &len) == FZN_NOTES_OK
	              && fzn_record_open(record, len, &rec) == FZN_RECORD_OK
	              && fzn_tree_open(rec, &node) == FZN_TREE_OK && fzn_notes_ref_of(&node, &ref),
	      "fixture: the first note's blob");
	blob_stub_drop(&ref);
	fzn_notebook_view w(node_ask, nullptr);

	CHECK(w.listed_texts().contains(QStringLiteral("(not here yet)"))
	              && !w.listed_texts().contains(QStringLiteral("never listed")),
	      "a note whose blob has not arrived lists as not here yet");
	for (i = 0; i < w.list()->count(); i++)
		if (w.list()->item(i)->text() == QStringLiteral("tagged  [home, work]"))
			row = i;
	CHECK(row >= 0 && w.list()->item(row)->toolTip() == QStringLiteral("home, work"),
	      "a labelled note shows its labels in its row and on hover (sec 983)");
	{
		char hex[65];
		int k;

		for (k = 0; k < (int)FZN_TREE_ID_LEN; k++)
			snprintf(hex + (2 * k), 3u, "%02x", unseen[k]);
		CHECK(w.open_note(QString::fromLatin1(hex)), "fixture: the pending note opens");
		CHECK(!w.editable(), "opened, a pending note's content cannot be edited");
	}
}

/* A NOTE'S LABELS EDITED, sec 983: typed as `a, b`, saved, read back on
 * opening and shown in the row; a label with a space and a comma-free
 * escape kept whole; cleared by emptying the field. */
static void test_labels_are_edited_and_shown(void)
{
	QString note;

	setup();
	fzn_notebook_view w(node_ask, nullptr);

	CHECK(w.new_note(QStringLiteral("errands")), "fixture: a note");
	note = w.open_id();
	CHECK(w.labels_text().isEmpty(), "a new note has no labels");
	w.set_labels_text(QStringLiteral(" to do , home,,"));
	CHECK(w.save(), "labels are saved with the note");
	CHECK(w.listed_texts().contains(QStringLiteral("errands  [to do, home]")),
	      "and shown in its row, a label with a space kept whole");
	w.set_labels_text(QString());
	CHECK(w.open_afresh(note) && w.labels_text() == QStringLiteral("to do, home"),
	      "opened again, the labels are read back");
	w.set_labels_text(QString());
	CHECK(w.save() && w.listed_texts().contains(QStringLiteral("errands")),
	      "emptied and saved, they are cleared");
	CHECK(w.open_note(note) && w.labels_text().isEmpty(), "and stay cleared");
	/* A LABEL HOLDING A COMMA, sec 1692: shown `\\,`, and an edit of the
	 * field keeps it one label. */
	w.set_labels_text(QStringLiteral("Team\\,s, Work"));
	CHECK(w.save() && w.listed_texts().contains(QStringLiteral("errands  [Team,s, Work]")),
	      "a typed \\, saved as a comma inside one label");
	w.set_labels_text(QString());
	CHECK(w.open_afresh(note) && w.labels_text() == QStringLiteral("Team\\,s, Work"),
	      "opened again, the comma shown escaped");
	w.set_labels_text(w.labels_text() + QStringLiteral(", home"));
	CHECK(w.save() && w.listed_texts().contains(QStringLiteral("errands  [Team,s, Work, home]")),
	      "a label added, Team,s still one label");
}

/* WHERE A NOTE STANDS, SAID, sec 987: one under two folders and one whose
 * folder is not here, from a listing and a `get note` canned as a node with
 * a second device's move would answer. */

/* PICTURES UNDER A NOTE, as a Keep import puts them (sec 1853): said by a button,
 * which goes in, as only a folder is entered by a tap. */
static void test_files_under_a_note()
{
	static char note[256], below[512], ask[96];
	const QString c = QStringLiteral("cc").repeated(32), e = QStringLiteral("ee").repeated(32);

	setup();
	snprintf(note, sizeof(note), "ok %d 0 1 1 %s blob 0 1 0 sea", FZN_NOTE_TYPE_LIST,
	         QStringLiteral("00").repeated(32).toLatin1().constData());
	snprintf(ask, sizeof(ask), "get note %s", c.toLatin1().constData());
	canned_line = ask;
	canned_reply = note;
	canned_line2 = "list note cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc 0";
	snprintf(below, sizeof(below), "ok 2 0 %s,%d,0,1,0,a.jpeg, %s,%d,%u,1,0,old.png,", e.toLatin1().constData(),
	         FZN_NOTE_TYPE_ATTACHMENT, QStringLiteral("dd").repeated(32).toLatin1().constData(), FZN_NOTE_TYPE_ATTACHMENT,
	         (unsigned)FZN_NOTE_FLAG_TRASHED);
	canned_reply2 = below;
	fzn_notebook_view w(node_ask, nullptr);

	CHECK(!w.go_under() && w.open_note(c) && w.under() == QStringLiteral("1 file(s) with this note..."),
	      "a note with a picture under it does not say so, or counts one thrown away");
	CHECK(w.go_under() && w.listed_texts() == QStringList{ QStringLiteral("a.jpeg") } && w.under().isEmpty(),
	      "the button does not go to what is under the note");
	canned_line2 = nullptr;
	canned_line = nullptr;
}

/* A NOTE CHANGED ON TWO DEVICES AT ONCE, sec 1987: its two versions are two
 * rows, each said; one opened is read by its row and read-only, with a way
 * to keep it, which asks the node to and opens the note as it stands. */
static void test_two_versions_are_said_and_kept(void)
{
	static char listing[512], got[256], keep[160];
	const QString c = QStringLiteral("cc").repeated(32);

	setup();
	snprintf(listing, sizeof(listing), "ok 2 0 %s,%d,0,1,1,from%%20the%%20nas, %s,%d,0,1,1,from%%20the%%20laptop,",
	         c.toLatin1().constData(), FZN_NOTE_TYPE_FOLDER, c.toLatin1().constData(), FZN_NOTE_TYPE_FOLDER);
	canned_line = "list note top 0";
	canned_reply = listing;
	fzn_notebook_view w(node_ask, nullptr);

	CHECK(w.listed_texts()
	              == QStringList({ QStringLiteral("from the nas/ (changed on two devices)"),
	                               QStringLiteral("from the laptop/ (changed on two devices)") }),
	      "a note's two versions were not said as such in their rows");
	snprintf(got, sizeof(got), "ok %d 0 1 1 %s blob 0 1 1 from%%20the%%20laptop", FZN_NOTE_TYPE_FOLDER,
	         QStringLiteral("00").repeated(32).toLatin1().constData());
	canned_line2 = "get note cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc row 1";
	canned_reply2 = got;
	CHECK(w.open_version(c, 1) && w.open_row() == 1 && w.title_text() == QStringLiteral("from the laptop")
	              && w.status().contains(QStringLiteral("changed on two devices"))
	              && w.findChild<QLineEdit *>(QStringLiteral("note_title"))->isReadOnly()
	              && !w.findChild<QPushButton *>(QStringLiteral("keep_version"))->isHidden(),
	      "the second version was not opened by its row, read-only, with a way to keep it");
	snprintf(keep, sizeof(keep), "set note %s row 1 keep", c.toLatin1().constData());
	canned_line2 = keep;
	canned_reply2 = "ok";
	const int writes = writes_asked;

	CHECK(w.keep_version() && writes_asked == writes + 1 && w.open_row() == -1
	              && w.status().contains(QStringLiteral("Kept this version")),
	      "keeping the version did not ask the node, or left it chosen");
	canned_line = canned_reply = canned_line2 = canned_reply2 = NULL;
}

/* A VERSION ALONE IN ITS FOLDER, sec 2011: the other of two moved to
 * another folder on another device. The node names which of two it is, so it
 * is said, opened by its row and read-only -- where before it was taken for
 * a note of one, editable, and a save ended the other unsaid -- and trashed
 * by its row. */
static void test_a_version_alone_in_its_folder(void)
{
	static char listing[512], got[256], trash[160];
	const QString c = QStringLiteral("cc").repeated(32);

	setup();
	snprintf(listing, sizeof(listing), "ok 1 0 %s,%d,0,1,1,from%%20the%%20laptop,,1,2", c.toLatin1().constData(),
	         FZN_NOTE_TYPE_FOLDER);
	canned_line = "list note top 0";
	canned_reply = listing;
	snprintf(got, sizeof(got), "ok %d 0 1 1 %s blob 0 1 1 from%%20the%%20laptop", FZN_NOTE_TYPE_FOLDER,
	         QStringLiteral("00").repeated(32).toLatin1().constData());
	canned_line2 = "get note cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc row 1";
	canned_reply2 = got;
	fzn_notebook_view w(node_ask, nullptr);

	CHECK(w.listed_texts()
	              == QStringList({ QStringLiteral("from the laptop/ (changed on two devices; 1 other version(s) in "
	                                              "another folder)") }),
	      "a version alone in its folder was not said as one of two");
	w.list()->setCurrentRow(0);
	CHECK(w.open_row() == 1 && w.title_text() == QStringLiteral("from the laptop")
	              && w.findChild<QLineEdit *>(QStringLiteral("note_title"))->isReadOnly()
	              && !w.findChild<QPushButton *>(QStringLiteral("keep_version"))->isHidden()
	              && w.findChild<QPushButton *>(QStringLiteral("trash_note"))->isEnabled(),
	      "a version alone in its folder was not opened by its row, read-only, keepable and trashable");
	snprintf(trash, sizeof(trash), "set note %s row 1 trash", c.toLatin1().constData());
	canned_line2 = trash;
	canned_reply2 = "ok";
	last_set[0] = '\0';
	CHECK(w.trash() && !strcmp(last_set, trash) && w.open_row() == -1
	              && w.status().contains(QStringLiteral("trash as this version")),
	      "a version's trash did not name its row, or did not say what became of the other");
	canned_line = canned_reply = canned_line2 = canned_reply2 = NULL;
}

/* A SAVE SAYS WHAT IT WAS OVER, sec 2011: the version read, by `get note ID
 * version`, named in each of its steps; a node that keeps a version which
 * came since beside it then has both. */
static void test_a_save_says_what_it_saw(void)
{
	static char reply[FZN_REPLY_MAX];
	QString id, seen;

	setup();
	fzn_notebook_view w(node_ask, nullptr);

	CHECK(w.new_note(QStringLiteral("Memo")), "fixture: a note");
	id = w.open_id();
	CHECK(w.open_note(id), "fixture: opened");
	seen = w.seen_version();
	CHECK(node_ask(nullptr, ("get note " + id + " version").toLatin1().constData(), reply, sizeof(reply)) > 3
	              && seen.size() == 32 && QString::fromLatin1(reply).trimmed() == QStringLiteral("ok ") + seen,
	      "the version read was not the node's");
	w.findChild<QLineEdit *>(QStringLiteral("note_title"))->setText(QStringLiteral("Memo, read"));
	w.findChild<QPlainTextEdit *>()->setPlainText(QStringLiteral("and its text"));
	last_set[0] = '\0';
	sets_unseen = 0;
	{
		const int writes = writes_asked;

		CHECK(w.save() && writes_asked >= writes + 2 && sets_unseen == 0
		              && strstr(last_set, (" seen " + seen + " ").toLatin1().constData()),
		      "a save did not say the version it was over in each of its steps");
	}
}

static void test_contested_and_elsewhere_are_said(void)
{
	static char listing[512], got[256];
	const QString c = QStringLiteral("cc").repeated(32), e = QStringLiteral("ee").repeated(32);

	setup();
	snprintf(listing, sizeof(listing), "ok 3 0 %s,%d,0,1,1,moved, %s,%d,0,0,0,lost, %s,%d,0,1,0,plain,",
	         c.toLatin1().constData(), FZN_NOTE_TYPE_NOTE, e.toLatin1().constData(),
	         FZN_NOTE_TYPE_NOTE, QStringLiteral("aa").repeated(32).toLatin1().constData(),
	         FZN_NOTE_TYPE_NOTE);
	canned_line = "list note top 0";
	canned_reply = listing;
	fzn_notebook_view w(node_ask, nullptr);

	CHECK(w.listed_texts()
	              == QStringList({ QStringLiteral("moved (in two folders)"),
	                               QStringLiteral("lost (its folder is not here)"),
	                               QStringLiteral("plain") }),
	      "a contested note and one whose folder is not here are said in their rows");
	/* A FOLDER, so no text is asked for and the status is the note's own. */
	snprintf(got, sizeof(got), "ok %d 0 1 1 %s blob 0 1 1 moved", FZN_NOTE_TYPE_FOLDER,
	         QStringLiteral("00").repeated(32).toLatin1().constData());
	canned_line = "get note cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
	canned_reply = got;
	CHECK(w.open_note(c) && w.status().contains(QStringLiteral("two folders")),
	      "opened, a contested note says it is in two folders");
	snprintf(got, sizeof(got), "ok %d 0 1 1 %s blob 0 0 0 lost", FZN_NOTE_TYPE_FOLDER,
	         QStringLiteral("00").repeated(32).toLatin1().constData());
	canned_line = "get note eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
	CHECK(w.open_note(e) && w.status().contains(QStringLiteral("folder is not here")),
	      "and one whose folder is not here says so");
	/* A SECOND VERSION COMES WHILE IT IS OPEN, sec 2195: under one folder, not two. */
	snprintf(got, sizeof(got), "ok %d 0 1 1 %s blob 0 1 1 moved", FZN_NOTE_TYPE_FOLDER,
	         QStringLiteral("00").repeated(32).toLatin1().constData());
	canned_line2 = "get note cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
	canned_reply2 = got;
	CHECK(w.open_note(c), "fixture: the note open");
	snprintf(listing, sizeof(listing), "ok 2 0 %s,%d,0,1,1,moved, %s,%d,0,1,1,moved,", c.toLatin1().constData(),
	         FZN_NOTE_TYPE_NOTE, c.toLatin1().constData(), FZN_NOTE_TYPE_NOTE);
	canned_line = "list note top 0";
	canned_reply = listing;
	w.refresh();
	CHECK(w.status().contains(QStringLiteral("on two devices at once")) && !w.status().contains(QStringLiteral("two folders")),
	      "a note of two versions in one folder was said to be in two");
	canned_line = canned_reply = canned_line2 = canned_reply2 = NULL;
}

/* A REFUSAL SAID WHERE THE PERSON IS LOOKING, sec 990: to the host's notice
 * hook when it gives one, in the status line when not, and logged either way. */
static void test_a_refusal_is_said_inline(void)
{
	QStringList log, notices;

	setup();
	{
		fzn_notebook_view w(node_ask, nullptr);

		w.set_log([&log](const QString &l) { log << l; });
		w.set_notice([&notices](const QString &l) { notices << l; });
		CHECK(w.new_note(QStringLiteral("n")) && !w.share_with(QStringLiteral("nobody"))
		              && notices.size() == 1 && notices[0].startsWith(QStringLiteral("Not shared"))
		              && log.contains(notices[0]),
		      "a refused share reaches the notice hook, and the log");
	}
	{
		fzn_notebook_view w(node_ask, nullptr);

		CHECK(w.new_note(QStringLiteral("m")) && !w.share_with(QStringLiteral("nobody"))
		              && w.status().startsWith(QStringLiteral("Not shared")),
		      "with no hook it is said in the status line");
	}
}

/* A FILE IN A FOLDER, sec 1001: attached through `put file`, its file's
 * state said when opened, fetched and saved -- the file store's answers
 * canned, as this suite's node has none. */
static void test_a_file_is_attached_fetched_and_saved(void)
{
	static const char REF[] = "11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff"
	                          "0102030405060708090a0b0c0d0e0f100102030405060708090a0b0c0d0e0f10"
	                          "0000000000012345";
	static char put_reply[200], fetch_line[200], save_line[240];
	QStringList log;

	setup();
	fzn_notebook_view w(node_ask, nullptr);

	w.set_log([&log](const QString &l) { log << l; });
	snprintf(put_reply, sizeof(put_reply), "ok %s private", REF);
	canned_line = "put file /tmp/film.mkv";
	canned_reply = put_reply;
	puts_stepped = 0;
	importing_view = &w;
	said_between.clear();
	CHECK(settled(w, w.attach_file(QStringLiteral("/tmp/film.mkv"))) && said_between == "Taking film.mkv: 30%..."
	              && w.listed_texts().contains(QStringLiteral("film.mkv"))
	              && w.title_text() == QStringLiteral("film.mkv") && puts_stepped == 1 && put_asked_after == 2,
	      "a file was not taken a step at a time, how far said, and attached in the folder by its name");
	importing_view = nullptr;
	CHECK(w.status().contains(QStringLiteral("not here")),
	      "an attachment whose file is not here did not say so");
	/* A PHONE'S PICKED FILE (sec 1532), attached from a staged copy under
	 * its name; content:... is a plain file here, named by what follows
	 * the scheme, as a picked name is (sec 2015). */
	{
		QTemporaryDir here, cache;
		const QString was = QDir::currentPath();
		const QByteArray cache_was = qgetenv("XDG_CACHE_HOME");

		qputenv("XDG_CACHE_HOME", cache.path().toUtf8());
		QDir::setCurrent(here.path());
		{
			QFile pick(QStringLiteral("content:clip.mkv"));
			(void)pick.open(QIODevice::WriteOnly);
			(void)pick.write("clip bytes");
		}
		CHECK(settled(w, w.attach_file(QStringLiteral("content:clip.mkv"))) && !strcmp(staged_read, "clip bytes")
		              && w.listed_texts().contains(QStringLiteral("clip.mkv")),
		      "a picked content:// file was not staged for the node and attached under its name");
		QDir::setCurrent(was);
		if (cache_was.isNull())
			qunsetenv("XDG_CACHE_HOME");
		else
			qputenv("XDG_CACHE_HOME", cache_was);
	}
	/* WHERE IT STANDS, through the typed client, sec 1203: by the verb
	 * here, as this suite's node reads no files in binary. */
	{
		static char state_line[100];

		snprintf(state_line, sizeof(state_line), "get file %.64s", REF);
		canned_line = state_line;
		canned_reply = "ok 2 3 40000 partial private 0";
		CHECK(w.open_note(w.open_id())
		              && w.status() == QStringLiteral("A file of 40000 bytes, 2 of 3 parts here."),
		      "a file part here was not said as so many parts of its whole");
		canned_reply = "ok 3 3 40000 whole private 0";
		CHECK(w.open_note(w.open_id()) && w.status() == QStringLiteral("A file of 40000 bytes, here."),
		      "a file whole here was not said to be");
		canned_reply = "error not all here";
		CHECK(w.open_note(w.open_id()) && w.status().contains(QStringLiteral("not here")),
		      "a file the node has never heard of was not said to be not here");
	}
	snprintf(fetch_line, sizeof(fetch_line), "fetch file %s", REF);
	canned_line = fetch_line;
	canned_reply = "ok";
	CHECK(w.fetch_attachment() && log.last().startsWith(QStringLiteral("Fetching")),
	      "the attachment's file was not asked for by its reference");
	/* A PART A REQUEST (sec 1706), the whole of it one part here. */
	snprintf(save_line, sizeof(save_line), "get file %s 0 74565 /tmp/out.mkv", REF);
	canned_line = save_line;
	{
		static char status_line[100];
		snprintf(status_line, sizeof(status_line), "get file %.64s", REF);
		canned_line2 = status_line;
		canned_reply2 = "ok 73 73 74565 whole private 0";
	}
	CHECK(settled(w, w.save_attachment(QStringLiteral("/tmp/out.mkv")))
	              && log.last() == QStringLiteral("Saved /tmp/out.mkv."),
	      "the attachment's file was not saved by its reference");
	canned_line = canned_reply = NULL;
	canned_line2 = canned_reply2 = NULL;
	/* BEGUN, the refusal said when it comes (sec 1710). */
	CHECK(settled(w, w.save_attachment(QStringLiteral("/tmp/out.mkv")))
	              && w.status().startsWith(QStringLiteral("The file was not saved")),
	      "a save the store refused was not said");
}

/* A FILE GOES WITH THE NOTE BEING WRITTEN, sec 2195, and where it goes is what it was when
 * asked, sec 2199: a host goes on behind the file dialog. */
static void test_a_file_goes_with_its_note(void)
{
	static const char REF[] = "11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff"
	                          "0102030405060708090a0b0c0d0e0f100102030405060708090a0b0c0d0e0f10"
	                          "0000000000012345";
	static char put_reply[200], save_line[240], status_line[100];
	QStringList log;
	QString trip;

	setup();
	fzn_notebook_view w(node_ask, nullptr);
	auto *body = w.findChild<QPlainTextEdit *>();

	w.set_log([&log](const QString &l) { log << l; });
	snprintf(put_reply, sizeof(put_reply), "ok %s private", REF);
	CHECK(w.new_folder(QStringLiteral("Trips")) && w.new_note(QStringLiteral("Hut")), "fixture: a folder and a note");
	trip = w.open_id();
	body->setPlainText(QStringLiteral("the way up"));
	const QString with = w.attach_to();
	CHECK(with == trip, "a file attached to an open note is not to go with it");
	put_done[0] = '\0';
	canned_line = "put file /tmp/hut.jpg";
	canned_reply = put_reply;
	CHECK(settled(w, w.attach_file(QStringLiteral("/tmp/hut.jpg"), with)) && w.open_id() == trip
	              && w.under() == QStringLiteral("1 file(s) with this note...") && w.body_text() == QStringLiteral("the way up"),
	      "a file attached did not go under its note, or the note was left");
	CHECK(!w.listed_texts().contains(QStringLiteral("hut.jpg")), "and lies in the folder beside it");
	/* WHAT IS OPEN BEHIND THE DIALOG by the time a file is chosen is another. */
	CHECK(w.new_note(QStringLiteral("Other")) && w.under().isEmpty(), "fixture: another note");
	put_done[0] = '\0';
	canned_line = "put file /tmp/map.jpg";
	CHECK(settled(w, w.attach_file(QStringLiteral("/tmp/map.jpg"), with)) && w.open_note(trip)
	              && w.under() == QStringLiteral("2 file(s) with this note..."),
	      "a file chosen for one note went with the one opened meanwhile");
	/* A NOTE WRITTEN AND NOT YET MADE is made, the file with it. */
	(void)w.open_note(QString());
	w.findChild<QLineEdit *>(QStringLiteral("note_title"))->setText(QStringLiteral("Lake"));
	const QString lake = w.attach_to();
	CHECK(lake.size() == 64 && lake == w.open_id() && w.title_text() == QStringLiteral("Lake"),
	      "a note not yet made lost its file to the folder");
	/* NO NOTE OPEN: the folder. */
	CHECK(w.descend(w.listed_ids().value((int)w.listed_texts().indexOf(QStringLiteral("Trips/"))), QStringLiteral("Trips"))
	              && w.attach_to() != trip && w.attach_to().size() == 64,
	      "a file attached with no note open is not to go into the folder");

	/* THE FILE SAVED IS THE ONE THE DIALOG NAMED. */
	snprintf(save_line, sizeof(save_line), "get file %s 0 74565 /tmp/out.jpg", REF);
	snprintf(status_line, sizeof(status_line), "get file %.64s", REF);
	canned_line = save_line;
	canned_reply = "ok";
	canned_line2 = status_line;
	canned_reply2 = "ok 73 73 74565 whole private 0";
	CHECK(w.new_note(QStringLiteral("Shown meanwhile"))
	              && settled(w, w.save_attachment(QStringLiteral("/tmp/out.jpg"), QString::fromLatin1(REF)))
	              && log.last() == QStringLiteral("Saved /tmp/out.jpg."),
	      "the file named in the dialog was not the one saved");
	canned_line = canned_reply = canned_line2 = canned_reply2 = NULL;
}

/* A PHONE HELD UPRIGHT, sec 989: the rows of buttons wrap, so the widget
 * fits 360 pixels, where their sum once set it at 823. */
static void test_it_fits_a_phone(void)
{
	setup();
	fzn_notebook_view w(node_ask, nullptr);

	CHECK(w.minimumSizeHint().width() <= 360,
	      "the notebook is wider than a phone held upright");
}

/* EVERY FIELD, LIST AND CHOOSER NAMED for a screen reader, sec 983: a button
 * is named by its text, these by nothing unless given one. */
static void test_every_field_has_an_accessible_name(void)
{
	QStringList unnamed;

	setup();
	fzn_notebook_view w(node_ask, nullptr);

	for (QWidget *c : w.findChildren<QWidget *>())
		if ((qobject_cast<QLineEdit *>(c) || qobject_cast<QPlainTextEdit *>(c)
		     || qobject_cast<QComboBox *>(c) || qobject_cast<QListWidget *>(c))
		    && c->accessibleName().isEmpty())
			unnamed << QString::fromLatin1(c->metaObject()->className());
	CHECK(unnamed.isEmpty(), "a field, list or chooser has no accessible name");
	if (!unnamed.isEmpty())
		fprintf(stderr, "  unnamed: %s\n", unnamed.join(QStringLiteral(", ")).toUtf8().constData());
}

/* A NOTE'S HISTORY, sec 603: its earlier versions listed, one read
 * read-only and kept on screen across a refresh, and restored as the note's
 * current text -- a new version, so the one it replaced is kept too. */
static void test_a_notes_history_is_read_and_restored(void)
{
	QString first = QStringLiteral("rye, two cups\n"), second = QStringLiteral("spelt, three\n");
	QString note;
	QStringList log;
	int i, found = -1, before;

	static char identity[160];
	setup();
	snprintf(identity, sizeof(identity), "ok %s %s", QByteArray(32, 0x51).toHex().constData(), QByteArray(32, 0x51).toHex().constData());
	canned_line2 = "get identity";
	canned_reply2 = identity;
	fzn_notebook_view w(node_ask, nullptr);

	w.set_log([&log](const QString &l) { log << l; });
	CHECK(w.new_note(QStringLiteral("Bread")), "fixture: a note");
	note = w.open_id();
	w.findChild<QPlainTextEdit *>()->setPlainText(first);
	CHECK(w.save(), "fixture: its first text saved");
	w.findChild<QPlainTextEdit *>()->setPlainText(second);
	CHECK(w.save(), "fixture: its second text saved");
	CHECK(w.open_note(note) && w.body_text() == second && w.viewing() == -1,
	      "the note opens on its current text");
	before = w.history().size();
	CHECK(before >= 1, "the note's earlier versions are listed");
	/* A SAVE THAT CHANGES THE TEXT IS ONE VERSION, sec 2195, and one that changes
	 * nothing none: the title went with each, and the history held two alike. */
	CHECK(w.save() && w.open_note(note) && w.history().size() == before, "a save of nothing new made a version");
	w.findChild<QPlainTextEdit *>()->setPlainText(first + second);
	CHECK(w.save() && w.open_note(note) && w.history().size() == before + 1, "a save of the text made two versions");
	w.findChild<QPlainTextEdit *>()->setPlainText(second);
	CHECK(w.save() && w.open_note(note), "fixture: the second text again");
	before = w.history().size();
	/* BY THE DEVICE IT WAS WRITTEN ON. */
	CHECK(w.history().value(0).contains(QStringLiteral("by this device")), "an earlier version says a key wrote it");
	{
		QComboBox *days = w.findChild<QComboBox *>(QStringLiteral("history_day"));
		QComboBox *versions = w.findChild<QComboBox *>(QStringLiteral("history"));

		CHECK(days && versions && days->count() == 2
		              && days->itemText(0) == QStringLiteral("Current version")
		              && days->itemText(1).endsWith(QStringLiteral("(%1)").arg(before))
		              && w.history().value(before - 1).startsWith(days->itemData(1).toString())
		              && versions->count() == 0 && !versions->isEnabled(),
		      "the day chooser offers the current version, then the one day with its count, "
		      "and no version is listed until a day is");
	}
	for (i = 0; i < before && found < 0; i++)
		if (w.view_version(i) && w.body_text() == first)
			found = i;
	CHECK(found >= 0, "the first text is among the earlier versions");
	CHECK(w.title_text() == QStringLiteral("Bread"), "an earlier version is not shown under its title");
	CHECK(w.viewing() == found && w.findChild<QPlainTextEdit *>()->isReadOnly()
	              && w.findChild<QPushButton *>(QStringLiteral("restore_version"))
	              && w.findChild<QPushButton *>(QStringLiteral("restore_version"))->isEnabled(),
	      "a version is shown read-only, and can be restored");
	CHECK(w.status().contains(QStringLiteral("earlier version")),
	      "the status says an earlier version is shown");
	/* A REFRESH KEEPS IT ON SCREEN. */
	w.refresh();
	CHECK(w.viewing() == found && w.body_text() == first,
	      "a refresh took the reader off the version they were reading");
	CHECK(w.restore_version(), "the version is restored");
	CHECK(w.viewing() == -1 && w.body_text() == first
	              && !w.findChild<QPlainTextEdit *>()->isReadOnly(),
	      "restored, the note's current text is the version's, and editable");
	CHECK(w.title_text() == QStringLiteral("Bread") && w.listed_texts().contains(QStringLiteral("Bread")), "restoring a version gave the note another title");
	CHECK(w.history().size() > before, "restoring kept the text it replaced as a version");
	CHECK(log.last().startsWith(QStringLiteral("Restored the version of")),
	      "the log is told what was restored");
	CHECK(!w.restore_version(), "the current version is not restored over itself");
	/* ANOTHER NOTE WITH A HISTORY OF ITS OWN, and its current version
	 * shown on opening it -- not the version number read in the first. */
	{
		QString other;
		int k;

		CHECK(w.new_note(QStringLiteral("Other")) && w.viewing() == -1, "fixture: another note");
		other = w.open_id();
		for (k = 0; k < 3; k++) {
			w.findChild<QPlainTextEdit *>()->setPlainText(QStringLiteral("other %1\n").arg(k));
			CHECK(w.save(), "fixture: the other note saved");
		}
		CHECK(w.open_note(note) && w.view_version(0) && w.viewing() == 0,
		      "fixture: an earlier version of the first note shown");
		CHECK(w.open_note(other) && w.viewing() == -1
		              && w.body_text() == QStringLiteral("other 2\n"),
		      "opening another note showed a version of it, not its current text");
	}
	CHECK(!w.view_version(w.history().size()), "a version past the last is not shown");
	canned_line2 = canned_reply2 = NULL;
}

/* A CHECKLIST'S EARLIER ITEMS, sec 604: shown as they were, ticks and all,
 * and not restored. */
/* THE HISTORY ONLY WHEN SOMETHING MOVED, sec 1205: a refresh with nothing
 * written lists no versions, one after a save does, and so does another
 * note opened. The
 * stamp is moved here where a node's journal would move it, at a write. */
static void test_history_is_listed_when_the_notes_move(void)
{
	QString bread, cake;
	int before;

	setup();
	fzn_notebook_view w(node_ask, nullptr);

	notes.store.stamp = stamp_of_test;
	notes.store.stamp_ctx = nullptr;
	test_stamp = 1;
	CHECK(w.new_note(QStringLiteral("Cake")), "fixture: a note");
	cake = w.open_id();
	CHECK(w.new_note(QStringLiteral("Bread")), "fixture: a second");
	bread = w.open_id();
	w.findChild<QPlainTextEdit *>()->setPlainText(QStringLiteral("rye\n"));
	test_stamp++;
	CHECK(w.save(), "fixture: a text saved");
	w.refresh();
	before = w.history().size();
	history_asked = 0;
	w.refresh();
	w.refresh();
	CHECK(!history_asked && w.history().size() == before,
	      "the history was listed again with nothing written");
	w.findChild<QPlainTextEdit *>()->setPlainText(QStringLiteral("spelt\n"));
	test_stamp++;
	CHECK(w.save(), "fixture: a second text saved");
	w.refresh();
	CHECK(history_asked, "the refresh after a save did not list the history again");
	history_asked = 0;
	CHECK(w.open_note(cake) && history_asked && w.history().isEmpty(),
	      "another note opened showed the last one's history");
	history_asked = 0;
	CHECK(w.open_note(bread) && history_asked && w.history().size() >= before,
	      "the first note opened again did not list its own");
	notes.store.stamp = nullptr;
}

/* THE WRITES IN BINARY, sec 1218: over the view's binary answer a folder,
 * a note in it, its title, labels, pin, a move to the top, trash and
 * restore, and a checklist's item added, ticked and removed -- each done,
 * and not one asked as a verb. */
static void test_the_writes_go_in_binary(void)
{
	QString folder, note;

	setup();
	fzn_notebook_view w(node_ask, nullptr);

	w.answer_binary(node_binary, nullptr);
	writes_asked = 0;
	CHECK(w.new_folder(QStringLiteral("Recipes")) && w.listed_texts().contains(QStringLiteral("Recipes/")),
	      "a folder was not made in binary");
	folder = w.listed_ids().value(0);
	CHECK(w.descend(folder, QStringLiteral("Recipes")) && w.new_note(QStringLiteral("Bread")),
	      "a note was not made in the folder in binary");
	note = w.open_id();
	w.findChild<QLineEdit *>(QStringLiteral("note_title"))->setText(QStringLiteral("Rye bread"));
	w.set_labels_text(QStringLiteral("baking, to do"));
	CHECK(w.save() && w.open_note(note) && w.title_text() == QStringLiteral("Rye bread")
	              && w.labels_text() == QStringLiteral("baking, to do"),
	      "a title and labels were not saved in binary");
	CHECK(w.seen_version().size() == 32, "the version read was not taken from the binary note, for a save to say");
	CHECK(w.pin(true) && w.cut() && w.ascend() && w.move_here()
	              && w.listed_ids().contains(note),
	      "a note was not pinned and moved to the top in binary");
	CHECK(w.open_note(note) && w.trash() && w.open_note(note) && w.restore(),
	      "a note was not trashed and restored in binary");
	CHECK(w.new_list(QStringLiteral("shopping")) && w.add_item(QStringLiteral("milk")) && w.toggle_item(0)
	              && w.body_text() == QStringLiteral("[x] milk") && w.remove_item(0) && w.body_text().isEmpty(),
	      "a checklist's item was not added, ticked and removed in binary");
	/* A TEXT PAST ONE MESSAGE, saved in pieces, sec 1219. */
	{
		QString text;
		int i;

		for (i = 0; i < 600; i++)
			text += QStringLiteral("line %1 of a long note\n").arg(i);
		CHECK(w.open_note(note) && (w.findChild<QPlainTextEdit *>()->setPlainText(text), w.save())
		              && w.open_note(note) && w.body_text() == text,
		      "a long text was not saved in pieces and read back");
	}
	CHECK(w.open_note(note) && w.trash(), "fixture: a note trashed");
	w.show_trash(true);
	CHECK(w.empty_trash(), "the trash was not emptied in binary");
	w.show_trash(false);
	CHECK(writes_asked == 0, "a write was asked as a verb with the binary answer there");
	w.answer_binary(nullptr, nullptr);
}

static void test_a_checklists_history_shows_its_items(void)
{
	QStringList seen;
	int i, found = -1;

	setup();
	fzn_notebook_view w(node_ask, nullptr);

	CHECK(w.new_list(QStringLiteral("Shopping")) && w.add_item(QStringLiteral("eggs"))
	              && w.add_item(QStringLiteral("milk")) && w.toggle_item(0),
	      "fixture: a checklist, two items, the first ticked");
	CHECK(w.body_text() == QStringLiteral("[x] eggs\n[ ] milk"),
	      "fixture: the current items, the first ticked");
	for (i = 0; i < w.history().size(); i++)
		if (w.view_version(i)) {
			seen << w.body_text();
			if (w.body_text() == QStringLiteral("[ ] eggs\n[ ] milk"))
				found = i;
		}
	CHECK(found >= 0, "the version before the tick did not show both items unticked");
	CHECK(seen.contains(QStringLiteral("[ ] eggs")), "the version with one item did not show it");
	CHECK(w.view_version(found) && w.findChild<QPlainTextEdit *>()->isReadOnly()
	              && !w.findChild<QPushButton *>(QStringLiteral("restore_version"))->isEnabled()
	              && !w.restore_version(),
	      "a checklist's earlier version was offered for restoring");
	CHECK(w.view_version(-1) && w.body_text() == QStringLiteral("[x] eggs\n[ ] milk"),
	      "the current items did not come back");
}

/* BY DAY, sec 605: versions on two days are two days in the chooser,
 * newest first, each with its count; a day picked shows its newest
 * version, and lists that day's alone, newest first. */
static void test_history_is_grouped_by_day(void)
{
	QString note;
	int k;

	setup();
	fzn_notebook_view w(node_ask, nullptr);

	CHECK(w.new_note(QStringLiteral("Diary")), "fixture: a note");
	note = w.open_id();
	for (k = 0; k < 2; k++) {
		w.findChild<QPlainTextEdit *>()->setPlainText(QStringLiteral("day one, %1\n").arg(k));
		CHECK(w.save(), "fixture: saved on the first day");
	}
	clock_ms += 86400000ull;
	for (k = 0; k < 3; k++) {
		w.findChild<QPlainTextEdit *>()->setPlainText(QStringLiteral("day two, %1\n").arg(k));
		CHECK(w.save(), "fixture: saved on the second day");
	}
	CHECK(w.open_note(note), "fixture: the note reopened");
	{
		QComboBox *days = w.findChild<QComboBox *>(QStringLiteral("history_day"));
		QComboBox *versions = w.findChild<QComboBox *>(QStringLiteral("history"));
		QString first_day = days->itemData(2).toString(), second_day = days->itemData(1).toString();
		int n1 = 0, n2 = 0, i;

		for (i = 0; i < w.history().size(); i++) {
			n1 += w.history()[i].startsWith(first_day);
			n2 += w.history()[i].startsWith(second_day);
		}
		CHECK(days->count() == 3 && second_day > first_day && n1 > 0 && n2 > 0
		              && n1 + n2 == w.history().size()
		              && days->itemText(1).endsWith(QStringLiteral("(%1)").arg(n2))
		              && days->itemText(2).endsWith(QStringLiteral("(%1)").arg(n1)),
		      "two days of versions were not two days, newest first, each with its count");
		days->setCurrentIndex(2);
		CHECK(w.viewing() == n1 - 1 && versions->count() == n1 && versions->isEnabled()
		              && versions->itemData(0).toInt() == n1 - 1
		              && versions->currentIndex() == 0,
		      "the first day picked did not show its newest version, its own listed alone");
		versions->setCurrentIndex(versions->count() - 1);
		CHECK(w.viewing() == 0 && days->currentIndex() == 2,
		      "the day's oldest version picked was not shown, or moved the day");
		w.refresh();
		CHECK(w.viewing() == 0 && days->currentIndex() == 2 && versions->count() == n1,
		      "a refresh moved the choosers off the version shown");
		days->setCurrentIndex(0);
		CHECK(w.viewing() == -1 && w.body_text() == QStringLiteral("day two, 2\n")
		              && versions->count() == 0,
		      "the current version did not come back");
	}
}

/* ---- what a poll meets, sec 2029 ------------------------------------------ */

static QPushButton *button_saying(QWidget &w, const QString &text)
{
	for (QPushButton *b : w.findChildren<QPushButton *>())
		if (b->text() == text)
			return b;
	return nullptr;
}

/* WHOM SHARE GIVES TO IS THE ONE CHOSEN, by key: a poll whose read of the
 * groups went unanswered refilled the chooser with the contacts alone, the
 * group chosen was not among them, and the chooser stood on the first
 * contact -- Share gave the note to carol. Refused, saying so. */
static void test_share_gives_to_the_one_chosen(void)
{
	uint8_t carol[FZN_PUBKEY_LEN];
	static fzn_group_t family;

	setup();
	memset(carol, 0xc4, sizeof(carol));
	CHECK(fzn_contact_add(&OPS, carol, "carol", 5u, 1u) == FZN_CONTACT_OK
	              && group_make(&OPS, "family", 0x6fu, &family),
	      "fixture: the contact carol and the group family");
	fzn_notebook_view w(node_ask, nullptr);
	QComboBox *chooser = nullptr;
	QPushButton *share = button_saying(w, QStringLiteral("Share"));

	for (QComboBox *c : w.findChildren<QComboBox *>())
		if (c->accessibleName() == QStringLiteral("Share with"))
			chooser = c;
	CHECK(chooser && share, "fixture: the share chooser and its button");
	if (!chooser || !share)
		return;
	CHECK(w.new_folder(QStringLiteral("trip")) && w.open_note(w.listed_ids().value(0)),
	      "fixture: a folder open");
	chooser->setCurrentIndex(chooser->findText(QStringLiteral("@family")));
	CHECK(chooser->currentText() == QStringLiteral("@family"), "fixture: the group chosen");
	silent_prefix = "list group";
	w.refresh();
	share->click();
	silent_prefix = NULL;
	CHECK(w.shared_with() == QStringLiteral("Not shared."),
	      "Share gave the note to another than the one chosen, the chosen one missing from a read");
	CHECK(w.status().contains(QStringLiteral("@family")),
	      "Share with the one chosen missing did not say why nothing was shared");
	/* AND BACK IN THE LIST, the one chosen is chosen again. */
	w.refresh();
	CHECK(chooser->currentText() == QStringLiteral("@family"),
	      "the one chosen was not chosen again once it was read again");
	share->click();
	CHECK(w.shared_with().startsWith(QStringLiteral("Shared with @family")),
	      "once read again, Share did not give to the one chosen");
}

/* WHERE THE SHARES COULD NOT BE READ, sec 2029: "Not shared." said a
 * shared note was not. */
static void test_unread_shares_are_not_said_unshared(void)
{
	uint8_t carol[FZN_PUBKEY_LEN];

	setup();
	memset(carol, 0xc4, sizeof(carol));
	CHECK(fzn_contact_add(&OPS, carol, "carol", 5u, 1u) == FZN_CONTACT_OK, "fixture: the contact carol");
	fzn_notebook_view w(node_ask, nullptr);

	CHECK(w.new_folder(QStringLiteral("trip")) && w.open_note(w.listed_ids().value(0))
	              && w.share_with(QStringLiteral("carol")),
	      "fixture: a folder shared with carol");
	silent_prefix = "list share";
	w.refresh();
	silent_prefix = NULL;
	CHECK(w.shared_with() != QStringLiteral("Not shared.")
	              && w.shared_with().contains(QStringLiteral("could not be read")),
	      "shares that could not be read were said as none");
	w.refresh();
	CHECK(w.shared_with() == QStringLiteral("Shared with carol."), "and read again, they are said");
}

/* A POLL KEEPS THE ITEM AT THE CURSOR, sec 2029: the checklist rewritten
 * at each poll put the cursor on the first line, so Tick and Remove hit
 * the first item whatever was chosen. Unchanged, it is not rewritten;
 * changed, the cursor stays on its item. */
static void test_a_poll_keeps_the_item_at_the_cursor(void)
{
	char reply[4096];
	QString id;
	int rewrites = 0;

	setup();
	fzn_notebook_view w(node_ask, nullptr);
	auto *body = w.findChild<QPlainTextEdit *>();
	QPushButton *tick = button_saying(w, QStringLiteral("Tick / untick"));
	QPushButton *remove = button_saying(w, QStringLiteral("Remove item"));
	auto put_cursor_on = [body](int line) {
		QTextCursor at(body->document()->findBlockByNumber(line));

		at.movePosition(QTextCursor::Right, QTextCursor::MoveAnchor, 2);
		body->setTextCursor(at);
	};

	CHECK(body && tick && remove, "fixture: the text, Tick and Remove");
	if (!body || !tick || !remove)
		return;
	CHECK(w.new_list(QStringLiteral("shopping")) && w.add_item(QStringLiteral("milk"))
	              && w.add_item(QStringLiteral("eggs")) && w.add_item(QStringLiteral("bread")),
	      "fixture: a checklist of three");
	id = w.open_id();
	put_cursor_on(2);
	QObject::connect(body, &QPlainTextEdit::textChanged, [&rewrites]() { rewrites++; });
	w.refresh();
	CHECK(rewrites == 0, "a poll rewrote a checklist that had not changed");
	CHECK(body->textCursor().blockNumber() == 2, "a poll moved the cursor off its item");
	tick->click();
	CHECK(w.body_text() == QStringLiteral("[ ] milk\n[ ] eggs\n[x] bread"),
	      "Tick after a poll did not tick the item at the cursor");
	CHECK(body->textCursor().blockNumber() == 2, "the tick moved the cursor off its item");
	/* CHANGED ELSEWHERE, the first removed: the cursor follows its item up. */
	node_ask(nullptr, ("remove item " + id + " 0").toUtf8().constData(), reply, sizeof(reply));
	w.refresh();
	CHECK(w.body_text() == QStringLiteral("[ ] eggs\n[x] bread") && body->textCursor().blockNumber() == 1,
	      "changed elsewhere, the cursor did not stay on its item");
	remove->click();
	CHECK(w.body_text() == QStringLiteral("[ ] eggs"), "Remove after a poll did not remove the item at the cursor");
}

/* AN UNANSWERED READ DOES NOT CLOSE THE NOTE, sec 2029: one poll the node
 * did not answer closed the note being edited, and the words typed went
 * with it. */
static void test_an_unanswered_read_keeps_the_note_and_the_words(void)
{
	QString id;

	setup();
	fzn_notebook_view w(node_ask, nullptr);
	auto *body = w.findChild<QPlainTextEdit *>();

	CHECK(body, "fixture: the text");
	if (!body)
		return;
	CHECK(w.new_note(QStringLiteral("Letter")), "fixture: a note");
	id = w.open_id();
	body->setPlainText(QStringLiteral("Dear Ada,"));
	quiet = 1;
	w.refresh();
	quiet = 0;
	CHECK(w.open_id() == id, "an unanswered read closed the note being edited");
	CHECK(w.body_text() == QStringLiteral("Dear Ada,") && w.title_text() == QStringLiteral("Letter"),
	      "an unanswered read lost the words typed");
	CHECK(w.status().contains(QStringLiteral("could not be read")), "an unanswered read was not said");
	w.refresh();
	CHECK(w.open_id() == id && w.body_text() == QStringLiteral("Dear Ada,"),
	      "answered again, the edit was not kept");
	CHECK(w.save() && w.open_note(id) && w.body_text() == QStringLiteral("Dear Ada,"),
	      "the edit kept through an unanswered read did not save");
}

/* ANOTHER NOTE OPENED OVER AN EDIT SAVES IT FIRST, sec 2029: an
 * attachment opened over the note being edited, and what was typed was
 * gone. */
static void test_another_note_opened_over_an_edit_saves_it(void)
{
	static const char REF[] = "11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff"
	                          "0102030405060708090a0b0c0d0e0f100102030405060708090a0b0c0d0e0f10"
	                          "0000000000012345";
	static char put_reply[200];
	QString letter, other;

	setup();
	fzn_notebook_view w(node_ask, nullptr);
	auto *body = w.findChild<QPlainTextEdit *>();

	CHECK(body, "fixture: the text");
	if (!body)
		return;
	CHECK(w.new_note(QStringLiteral("Other")), "fixture: a note");
	other = w.open_id();
	CHECK(w.new_note(QStringLiteral("Letter")), "fixture: a second note");
	letter = w.open_id();
	body->setPlainText(QStringLiteral("Dear Ada,"));
	snprintf(put_reply, sizeof(put_reply), "ok %s private", REF);
	canned_line = "put file /tmp/film.mkv";
	canned_reply = put_reply;
	CHECK(settled(w, w.attach_file(QStringLiteral("/tmp/film.mkv"))) && w.title_text() == QStringLiteral("film.mkv"),
	      "fixture: a file attached and opened");
	canned_line = canned_reply = NULL;
	put_done[0] = '\0';
	CHECK(w.open_note(letter) && w.body_text() == QStringLiteral("Dear Ada,"),
	      "an attachment opened over an edit lost what was typed");
	body->setPlainText(QStringLiteral("Dear Ada, again"));
	CHECK(w.open_note(other) && w.open_note(letter) && w.body_text() == QStringLiteral("Dear Ada, again"),
	      "another note opened over an edit lost what was typed");
}

/* EVERY WAY OUT OF A NOTE KEEPS WHAT WAS TYPED IN IT, sec 2195: the trash and
 * the archive took the note as it was before, and a new one, the trash shown or
 * a folder entered closed it over the edit, unsaid. */
static void test_no_way_out_of_a_note_loses_what_was_typed(void)
{
	static const char *const WAYS[] = { "trash", "archive", "show trash", "show archive", "new note", "new list",
		                            "new task", "new event", "new person", "a folder", "up", "whose notes",
		                            "an earlier version" };
	QString folder;

	setup();
	fzn_notebook_view w(node_ask, nullptr);
	auto *body = w.findChild<QPlainTextEdit *>();

	CHECK(body && w.new_folder(QStringLiteral("Folder")), "fixture: the text, and a folder");
	if (!body)
		return;
	folder = w.listed_ids().value(0);
	for (size_t i = 0; i < sizeof(WAYS) / sizeof(WAYS[0]); i++) {
		const QString way = QString::fromLatin1(WAYS[i]), want = QStringLiteral("typed before ") + way;
		char what[96];

		if (way == QStringLiteral("up"))
			CHECK(w.descend(folder, QStringLiteral("Folder")), "fixture: in the folder");
		CHECK(w.new_note(way), "fixture: a note");
		const QString id = w.open_id();
		body->setPlainText(QStringLiteral("before"));
		CHECK(w.save(), "fixture: its first text");
		body->setPlainText(want);
		switch (i) {
		case 0: (void)w.trash(); break;
		case 1: (void)w.archive(true); break;
		case 2: w.show_trash(true); w.show_trash(false); break;
		case 3: w.show_archived(true); w.show_archived(false); break;
		case 4: (void)w.new_note(QStringLiteral("next")); break;
		case 5: (void)w.new_list(QStringLiteral("next")); break;
		case 6: (void)w.new_task(QStringLiteral("next")); break;
		case 7: (void)w.new_event(QStringLiteral("next")); break;
		case 8: (void)w.new_person(QStringLiteral("next")); break;
		case 9: (void)w.descend(folder, QStringLiteral("Folder")); (void)w.ascend(); break;
		case 10: (void)w.ascend(); break;
		case 11: (void)w.open_tree(QString()); break;
		default: (void)w.view_version(0); break;
		}
		snprintf(what, sizeof(what), "%s threw away what was typed in the note", WAYS[i]);
		CHECK(w.open_note(id) && w.body_text() == want, what);
	}
}

/* AN EDIT THE PROGRAM DIED OVER IS BACK, sec 2195: a note typed in and the
 * program stopped, as Android stops one, had only what was last saved. */
static void test_an_edit_survives_the_program_stopped(void)
{
	char reply[4096];
	QString id;

	setup();
	draft_rows.clear();
	/* NEVER ENDED: neither a close nor a leaving saves it. */
	auto *killed = new fzn_notebook_view(node_ask, nullptr);
	killed->answer_binary(node_binary, nullptr);
	auto *title = killed->findChild<QLineEdit *>(QStringLiteral("note_title"));
	auto *body = killed->findChild<QPlainTextEdit *>();

	CHECK(title && body && killed->new_note(QStringLiteral("Letter")), "fixture: a note");
	id = killed->open_id();
	body->setPlainText(QStringLiteral("Dear Ada,"));
	CHECK(killed->save() && draft_rows.isEmpty(), "a note saved is still kept as an edit");
	title->setText(QStringLiteral("Letter to Ada"));
	body->setPlainText(QStringLiteral("Dear Ada,\nI am"));
	QElapsedTimer waited; /* the node's clock here ticks as it is read */
	for (waited.start(); draft_rows.isEmpty() && waited.elapsed() < 5000;)
		QCoreApplication::processEvents(QEventLoop::AllEvents, 50);
	/* CHANGED ELSEWHERE while the program was away: what is saved names the
	 * version it was typed over, so the two are kept side by side (sec 2011). */
	const QByteArray typed_over = QByteArray::fromHex(draft_rows.isEmpty() ? QByteArray() : draft_rows.first().left(32));
	CHECK(typed_over.size() == 16, "the edit kept does not say which version it was typed over");
	CHECK(node_ask(nullptr, ("set note " + id + " title Changed").toUtf8().constData(), reply, sizeof(reply))
	              && strncmp(reply, "ok", 2) == 0,
	      "fixture: changed since");
	{
		fzn_notebook_view w(node_ask, nullptr);

		w.answer_binary(node_binary, nullptr);
		CHECK(w.open_note(id) && w.title_text() == QStringLiteral("Letter to Ada")
		              && w.body_text() == QStringLiteral("Dear Ada,\nI am"),
		      "an edit was gone with the program it was typed in");
		CHECK(w.status().contains(QStringLiteral("had not saved is back")), "and nothing said it is one");
		w.refresh();
		CHECK(w.body_text() == QStringLiteral("Dear Ada,\nI am"), "a refresh threw the edit away");
		sought = typed_over;
		sought_met = 0;
		CHECK(w.save() && draft_rows.isEmpty(), "saved, the edit is still kept");
		sought.clear();
		CHECK(sought_met > 0, "an edit brought back was saved over a change made since, as if it had been seen");
		CHECK(node_ask(nullptr, ("get note " + id).toUtf8().constData(), reply, sizeof(reply))
		              && strstr(reply, "Letter%20to%20Ada"),
		      "the edit brought back was not the one saved");
	}
	/* `killed` goes with the process, as the program it stands for does. */
	draft_rows.clear();
}

int main(int argc, char **argv)
{
	qputenv("QT_QPA_PLATFORM", "offscreen");

	QApplication app(argc, argv);

	memset(SELF, 0x51, sizeof(SELF));
	test_files_under_a_note();
	test_no_way_out_of_a_note_loses_what_was_typed();
	test_an_edit_survives_the_program_stopped();
	test_an_empty_notebook_and_a_silent_node_read_differently();
	test_shared_notes_are_said_where_none_are_ones_own();
	test_notes_are_made_saved_and_read_back();
	test_an_address_book_entry_is_edited_as_lines();
	test_an_event_is_made_and_edited_as_lines();
	test_an_events_times_are_chosen();
	test_an_events_rule_is_chosen();
	test_an_events_reminder_is_chosen();
	test_a_birthday_is_chosen();
	test_an_events_zone_is_chosen();
	test_a_tasks_priority_is_chosen();
	test_a_description_keeps_its_lines();
	test_an_address_is_filled_in();
	test_a_task_is_made_and_edited_as_lines();
	test_an_entry_is_edited_as_rows();
	test_an_entrys_fields_as_a_newcomer_meets_them();
	test_a_persons_photo_is_shown();
	test_a_mail_is_shown_read();
	test_a_mails_attachment_is_saved();
	test_an_invitation_is_added_to_the_calendar();
	test_a_folder_is_exported();
	test_a_folder_as_files();
	test_an_alarm_is_said();
	test_a_task_is_marked_done();
	test_the_trash_is_its_own_view();
	test_erasing_and_naming_are_asked_inline();
	test_sharing_is_warned_before_and_said_after();
	test_a_shared_tree_reads_and_cannot_be_written();
	test_anothers_list_is_ticked_and_added_to();
	test_an_export_is_imported_into_the_open_folder();
	test_a_checklist_is_lines_ticked_one_at_a_time();
	test_a_checklist_is_used_as_one();
	test_history_is_listed_when_the_notes_move();
	test_the_writes_go_in_binary();
	test_a_note_opened_by_id_is_shown_in_its_folder();
	test_a_note_whose_folder_is_not_reached_says_so();
	test_a_note_is_cut_and_moved();
	test_pinned_first_and_the_archive_apart();
	test_a_refresh_keeps_the_readers_place();
	test_a_refresh_keeps_an_unsaved_edit();
	test_a_note_typed_before_it_is_made_is_kept();
	test_a_closed_window_loses_nothing_typed();
	test_a_large_folder_is_listed_whole_and_read_once();
	test_a_pending_note_says_so_and_labels_show();
	test_labels_are_edited_and_shown();
	test_every_field_has_an_accessible_name();
	test_it_fits_a_phone();
	test_a_file_is_attached_fetched_and_saved();
	test_a_file_goes_with_its_note();
	test_a_refusal_is_said_inline();
	test_contested_and_elsewhere_are_said();
	test_two_versions_are_said_and_kept();
	test_a_version_alone_in_its_folder();
	test_a_save_says_what_it_saw();
	test_a_notes_history_is_read_and_restored();
	test_a_checklists_history_shows_its_items();
	test_history_is_grouped_by_day();
	test_every_chooser_is_the_hooked_kind();
	test_share_gives_to_the_one_chosen();
	test_unread_shares_are_not_said_unshared();
	test_a_poll_keeps_the_item_at_the_cursor();
	test_an_unanswered_read_keeps_the_note_and_the_words();
	test_another_note_opened_over_an_edit_saves_it();
	if (failures) {
		fprintf(stderr, "notebook_view_test: %d of %d checks failed\n", failures, checks);
		return 1;
	}
	printf("notebook_view_test: all %d checks passed\n", checks);
	return 0;
}
