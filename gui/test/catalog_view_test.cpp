/* The file catalog's view, sec 2114, over a store this test makes with the library and a
 * scripted node: the versions listed newest first, how each is kept, the watcher's line and
 * its button, a version's files and a find among them, what changed between two, a
 * restore into an empty folder and one stopped, a store others could read refused, and,
 * between this user's devices, a grant given and taken back and a pull followed to its end.
 * Secs 2133-2135: a version made from here, stopped and refused; all that is kept of one path,
 * and what it was; one path restored beside what has its name; a pull stopped, and one already
 * running followed. */
#include "../catalog_facts.h"
#include "../catalog_view.h"
#include "shot.h"

extern "C" {
#include "../../file_catalog/file_catalog.h"
#include "../../session/aead_monocypher.h"
#include "../../session/hash_monocypher.h"
#include "../../session/random_system.h"
#include "../../wire/cmd.h"
#include "../../wire/generated/catalog_sync.h"
#include "../../wire/generated/catalog_sync_build.h"
#include "../../wire/status.h"
}

#include <QApplication>
#include <QComboBox>
#include <QDir>
#include <QElapsedTimer>
#include <QFileDialog>
#include <QFile>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QTableWidget>
#include <QTimer>
#include <QTemporaryDir>

#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include <vector>

static int checks, failures;

#define CHECK(ok, why) \
	do { \
		checks++; \
		if (!(ok)) { \
			failures++; \
			fprintf(stderr, "  FAIL catalog_view_test.cpp:%d: %s\n", __LINE__, why); \
		} \
	} while (0)

#define PHONE "5555555555555555555555555555555555555555555555555555555555555555"
#define NAS "2222222222222222222222222222222222222222222222222222222222222222"

static QStringList asked;
static bool nas_gone, watching, too_old, busy_pull, other_pull, long_pull, stopped_pull, forgot_pull;
static int pull_ticks;
static QByteArray store_dir, root_dir, pull_root, pull_into;
static std::vector<std::pair<QByteArray, QByteArray>> grants; /* root, store */

static size_t node(void *, const char *line, char *reply, size_t cap)
{
	const QByteArray l(line);
	QByteArray r = "unsupported";

	asked << QString::fromUtf8(l);
	if (l.startsWith("list sibling"))
		r = nas_gone ? "ok 1 0 " PHONE ",10.0.0.4:4000,paired,3,phone" : "ok 1 0 " NAS ",10.0.0.2:4000,paired,3,nas";
	else if (l == "get schema catalog/watch/src")
		r = "ok catalog/watch/src,text,host,5,256,-,-,advanced,watch";
	else if (l.contains("catalog/watch/src") && (l.startsWith("set ") || l.startsWith("clear ") || l.startsWith("remove "))) {
		watching = l.startsWith("set ");
		r = "ok";
	}
	return (size_t)snprintf(reply, cap, "%s\n", r.constData());
}

/* ------------------------------------------------- the binary node */

static size_t framed(uint8_t *out, size_t at, size_t cap, const uint8_t *msg, size_t len)
{
	if (at + 2u + len > cap)
		return at;
	out[at] = (uint8_t)(len >> 8);
	out[at + 1u] = (uint8_t)len;
	memcpy(out + at + 2u, msg, len);
	return at + 2u + len;
}

static size_t status(uint8_t *out, size_t at, size_t cap, fzn_status_t code, const char *why)
{
	uint8_t m[FZN_STATUS_LEN_MAX];

	return framed(out, at, cap, m, fzn_status_write(m, sizeof m, code, why));
}

/* A FIELD OF A REQUEST: a 16-bit length, then the bytes. */
static QByteArray field(const uint8_t *msg, size_t len, size_t *at)
{
	if (*at + 2u > len)
		return QByteArray();
	const size_t n = (size_t)msg[*at] << 8 | msg[*at + 1u];
	if (*at + 2u + n > len)
		return QByteArray();
	const QByteArray out((const char *)msg + *at + 2u, (int)n);
	*at += 2u + n;
	return out;
}

static int bnode(void *, const uint8_t *msg, size_t len, uint8_t *reply, size_t cap, size_t *reply_len)
{
	uint8_t body[9000], m[9100];
	uint32_t body_len = 0, m_len = 0;
	size_t at = 0;

	if (len < 2 || msg[0] != FZN_CMD_CATALOG || too_old) {
		/* NOT A CATALOG'S, or a node from before: malformed, and the client asks in text. */
		*reply_len = status(reply, 0, cap, FZN_STATUS_MALFORMED, NULL);
		return FZN_RPC_OK;
	}
	asked << QStringLiteral("binary catalog %1").arg(msg[1]);
	switch (msg[1]) {
	case FZN_CATALOG_SYNC_OP_WATCHES:
		if (watching
		    && fzn_catalog_sync_watch_row_build(body, sizeof body, FZN_CATALOG_SYNC_WATCH_STATE_WATCHING,
		                                        FZN_CATALOG_SYNC_WATCH_HEARING_INOTIFY, 4321u, 1u, 3u * 3600u * 1000u, 3u, 0u,
		                                        (const uint8_t *)"src", 3u, (const uint8_t *)root_dir.constData(),
		                                        (uint32_t)root_dir.size(), (const uint8_t *)store_dir.constData(),
		                                        (uint32_t)store_dir.size(), (const uint8_t *)"", 0u, &body_len)
		               == SITU_OK
		    && fzn_catalog_sync_message_build_watch_row(m, sizeof m, (uint8_t)FZN_CMD_CATALOG, body, body_len, &m_len) == SITU_OK)
			at = framed(reply, at, cap, m, m_len);
		break;
	case FZN_CATALOG_SYNC_OP_GRANTS:
		for (const auto &g : grants) {
			uint8_t host[32];

			memset(host, 0x22, sizeof host);
			if (fzn_catalog_sync_grant_build(body, sizeof body, host, (const uint8_t *)g.first.constData(), (uint32_t)g.first.size(),
			                                 (const uint8_t *)g.second.constData(), (uint32_t)g.second.size(), &body_len)
			            == SITU_OK
			    && fzn_catalog_sync_message_build_grant_row(m, sizeof m, (uint8_t)FZN_CMD_CATALOG, body, body_len, &m_len)
			               == SITU_OK)
				at = framed(reply, at, cap, m, m_len);
		}
		break;
	case FZN_CATALOG_SYNC_OP_GRANT: {
		size_t p = 2u + 32u;
		const QByteArray root = field(msg, len, &p), store = field(msg, len, &p);

		if (msg[2] != 0x22)
			return (*reply_len = status(reply, 0, cap, FZN_STATUS_ERROR, "no such host")), FZN_RPC_OK;
		grants.push_back({ root, store });
		break;
	}
	case FZN_CATALOG_SYNC_OP_REVOKE: {
		size_t p = 2u + 32u;
		const QByteArray root = field(msg, len, &p);

		for (size_t i = 0; i < grants.size(); i++)
			if (grants[i].first == root) {
				grants.erase(grants.begin() + (long)i);
				break;
			}
		break;
	}
	case FZN_CATALOG_SYNC_OP_PULL: {
		size_t p = 2u + 32u + 8u;

		if (busy_pull)
			return (*reply_len = status(reply, 0, cap, FZN_STATUS_BUSY, "another pull is running here: ask again once it is done")),
			       FZN_RPC_OK;
		pull_root = field(msg, len, &p);
		pull_into = field(msg, len, &p);
		pull_ticks = 0;
		break;
	}
	case FZN_CATALOG_SYNC_OP_PULL_STOP: {
		size_t p = 2u;
		const QByteArray root = field(msg, len, &p), into = field(msg, len, &p);

		if (root != pull_root || into != pull_into || !long_pull)
			return (*reply_len = status(reply, 0, cap, FZN_STATUS_ERROR, "no pull is running here")), FZN_RPC_OK;
		long_pull = false;
		stopped_pull = true;
		break;
	}
	case FZN_CATALOG_SYNC_OP_PULL_STATE: {
		const int stage = forgot_pull    ? FZN_CATALOG_SYNC_PULL_STAGE_IDLE
		                  : stopped_pull ? FZN_CATALOG_SYNC_PULL_STAGE_STOPPED
		                  : long_pull    ? FZN_CATALOG_SYNC_PULL_STAGE_PIECES
		                  : other_pull ? FZN_CATALOG_SYNC_PULL_STAGE_DONE
		                  : pull_ticks++ == 0 ? FZN_CATALOG_SYNC_PULL_STAGE_PIECES
		                                      : FZN_CATALOG_SYNC_PULL_STAGE_DONE;
		const QByteArray root = forgot_pull ? QByteArray() : other_pull ? QByteArray("/srv/other") : pull_root;

		if (fzn_catalog_sync_pull_row_build(body, sizeof body, (fzn_catalog_sync_pull_stage_t)stage, 4u, 40u, 10u, 12u,
		                                    4u * 1024u * 1024u, 1024u * 1024u, 150u, 5u, (const uint8_t *)"", 0u,
		                                    (const uint8_t *)root.constData(), (uint32_t)root.size(),
		                                    (const uint8_t *)pull_into.constData(), (uint32_t)pull_into.size(), &body_len)
		            == SITU_OK
		    && fzn_catalog_sync_message_build_pull_row(m, sizeof m, (uint8_t)FZN_CMD_CATALOG, body, body_len, &m_len) == SITU_OK)
			at = framed(reply, at, cap, m, m_len);
		break;
	}
	}
	*reply_len = status(reply, at, cap, FZN_STATUS_OK, NULL);
	return FZN_RPC_OK;
}

/* ------------------------------------------------------------ fixtures */

static void put(const QString &path, const QByteArray &bytes)
{
	QFile f(path);

	if (f.open(QIODevice::WriteOnly | QIODevice::Truncate))
		f.write(bytes);
}

static fzn_hash_ops_t hash;
static fzn_aead_ops_t aead;
static fzn_random_ops_t rng;

static uint64_t scan(const QByteArray &store, const QByteArray &root)
{
	fzn_file_catalog_store_t s;
	fzn_file_catalog_scan_result_t res;

	memset(&s, 0, sizeof s);
	if (fzn_file_catalog_store_open(&s, store.constData(), 1, &hash, &aead, &rng) != FZN_FILE_CATALOG_OK)
		return 0;
	const fzn_file_catalog_err_t err = fzn_file_catalog_scan(&s, root.constData(), 0, nullptr, nullptr, &res);
	fzn_file_catalog_store_close(&s);
	return err == FZN_FILE_CATALOG_OK ? res.number : 0;
}

static void wait_quiet(fzn_catalog_view &v)
{
	QElapsedTimer t;

	t.start();
	while (v.busy() && t.elapsed() < 120000)
		QCoreApplication::processEvents(QEventLoop::AllEvents, 50);
}

static bool any(const QStringList &rows, const QString &start, const QString &holds = QString())
{
	for (const QString &r : rows)
		if (r.startsWith(start) && r.contains(holds))
			return true;
	return false;
}

/* TILL `test` HOLDS, or two minutes. */
template <typename f> static bool till(f test)
{
	QElapsedTimer t;

	t.start();
	while (!test() && t.elapsed() < 120000)
		QCoreApplication::processEvents(QEventLoop::AllEvents, 10);
	return test();
}

static QByteArray read_back(const QString &path)
{
	QFile f(path);

	return f.open(QIODevice::ReadOnly) ? f.readAll() : QByteArray("(absent)");
}

static QString fact(const QList<fzn_catalog_fact> &facts, const char *name)
{
	for (const auto &f : facts)
		if (f.name == QLatin1String(name))
			return f.value;
	return QStringLiteral("(none)");
}

/* THE WORDS OF WHAT THE KERNEL KEEPS AS BYTES, over an entry made here: no
 * filesystem is asked to hold an access list or a capability. */
static void test_facts()
{
	/* The owner rw, user 1001 rwx, the group r-x, the mask r--, others none. */
	static uint8_t acl[] = { 2, 0, 0, 0, 1, 0, 6, 0, 255, 255, 255, 255, 2, 0, 7, 0, 0xe9, 3, 0, 0, 4, 0, 5, 0, 255, 255, 255, 255,
		                 16, 0, 4, 0, 255, 255, 255, 255, 32, 0, 0, 0, 255, 255, 255, 255 };
	static uint8_t cap[] = { 1, 0, 0, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 };
	static uint8_t label[] = "unconfined_u", raw[] = { 0, 255, 16 };
	static fzn_file_catalog_xattr_t x[] = { { (char *)"system.posix_acl_access", acl, sizeof acl },
		                                { (char *)"security.capability", cap, sizeof cap },
		                                { (char *)"security.selinux", label, sizeof label },
		                                { (char *)"user.raw", raw, sizeof raw } };
	static fzn_file_catalog_extent_t holes[] = { { 0, 4096 }, { 1048576, 4096 } };
	static fzn_file_catalog_piece_t piece[1];
	static fzn_file_catalog_entry_t e;

	e.type = FZN_FILE_CATALOG_REGULAR;
	e.mode = 04640u;
	e.uid = 1000;
	e.gid = 100;
	snprintf(e.user, sizeof e.user, "ana");
	e.size = 3u * 1048576u;
	e.mtime.s = 1700000000;
	e.mtime.ns = 123456789u;
	e.xattrs = x;
	e.n_xattrs = 4;
	e.flags_known = 1;
	e.flags = 0x10u | 0x40u;
	e.nlink = 2;
	e.sparse = 1;
	e.extents = holes;
	e.n_extents = 2;
	memset(piece[0].digest, 0xab, 32);
	e.pieces = piece;
	e.n_pieces = 1;
	e.content = FZN_FILE_CATALOG_CONTENT_DIGEST_ONLY;
	const QList<fzn_catalog_fact> f = fzn_catalog_facts(&e, QStringLiteral("file"));

	CHECK(fact(f, "Owner") == "ana (1000): may read and write it" && fact(f, "Everyone else") == "no access",
	      "who may do what is not said in words");
	/* THE MASK APPLIED: r-x and rwx both come to r--, whatever they say. */
	CHECK(fact(f, "Group") == "100: may read it" && fact(f, "Also") == "user 1001: may read it",
	      "an access list is said without its mask, more than it gives");
	CHECK(fact(f, "Mode").startsWith("rwSr----- (4640)"),
	      "the mode is not said as ls does, with its number");
	CHECK(fact(f, "Allowed when run") == "cap_net_bind_service", "a program's capabilities are not said by name");
	CHECK(fact(f, "Extended attributes") == "security.selinux = unconfined_u\nuser.raw = 00 ff 10",
	      "an attribute's text is not said as text, or its bytes as bytes");
	CHECK(fact(f, "Flags") == "nobody may change it (i)\nleft out by dump (d)" && fact(f, "Size") == "3.0 MB (3,145,728 bytes)",
	      "the flags, or the exact size, are not said");
	CHECK(fact(f, "Modified").endsWith(".123456789") && fact(f, "Names").startsWith("2 name(s)"),
	      "a time to the nanosecond, or the hard links, are not said");
	CHECK(fact(f, "Data between holes") == "4.0 KB from byte 0\n4.0 KB from byte 1,048,576"
	              && fact(f, "Digest") == QString(64, 'x').replace("xx", "ab") && fact(f, "Its bytes").contains("cannot be restored"),
	      "the holes, the digest, or that the bytes are not kept, are not said");
	/* WHAT MOVED says what it was; what did not, nothing. */
	fzn_file_catalog_entry_t was = e;
	was.mode = 0600u;
	was.n_xattrs = 0;
	const QList<fzn_catalog_fact> m = fzn_catalog_moved(fzn_catalog_facts(&was, QStringLiteral("file")), f);
	CHECK(fact(m, "Mode").endsWith("before: rw------- (0600)") && !fact(m, "Owner").contains("before")
	              && fact(m, "Also").endsWith("before: none"),
	      "what a path was before it changed is not said beside what it is");
}

/* A VERSION MADE FROM HERE, sec 2133. */
static void test_make(fzn_catalog_view &v, const QTemporaryDir &dir, QStringList &logged)
{
	const QString tree = dir.filePath(QStringLiteral("mine")), kept = dir.filePath(QStringLiteral("vault"));

	QDir().mkpath(tree + QStringLiteral("/in"));
	QDir().mkpath(kept);
	(void)chmod(kept.toUtf8().constData(), 0755);
	put(tree + QStringLiteral("/in/diary.txt"), "monday");
	for (int i = 0; i < 6; i++)
		put(tree + QStringLiteral("/bulk%1").arg(i), QByteArray(16 * 1024 * 1024, (char)('a' + i)));
	v.set_store(kept);
	wait_quiet(v);
	/* STOPPED: nothing kept, and said. */
	CHECK(v.make_version(tree) && v.making() && v.busy(), "a version was not begun, or held the window till it was made");
	CHECK(!v.make_version(tree), "a second version was begun over the first");
	v.stop();
	wait_quiet(v);
	CHECK(v.status().startsWith("Stopped. No version was made") && v.versions().isEmpty(),
	      "a version stopped is not said so, or was kept");
	CHECK(logged.filter("Stopping the version of " + tree).size() == 1, "the stop was not logged");
	/* THE FIRST, in a folder that was empty and anybody's to read. */
	CHECK(v.make_version(tree), "the first version was not begun");
	CHECK(till([&v]() { return v.status().startsWith("Making the first version of ") && v.status().contains(" read"); }),
	      "how far the version is, is not said");
	wait_quiet(v);
	struct stat st;
	CHECK(v.status() == "Version 1 of " + tree + " is made: 9 path(s)." && v.versions().size() == 1
	              && stat(kept.toUtf8().constData(), &st) == 0 && (st.st_mode & 0777) == 0700,
	      "the first version was not made, or not listed, or its folder left open to others");
	/* NOTHING CHANGED, no version; one change, the next, listed while the
	 * paths below stay. */
	CHECK(v.make_version(tree), "a version of an unchanged tree was not tried");
	wait_quiet(v);
	CHECK(v.status().startsWith("Nothing in " + tree + " has changed") && v.versions().size() == 1,
	      "a tree unchanged made a version, or is not said");
	v.choose(0);
	(void)v.show_paths();
	wait_quiet(v);
	const QStringList below = v.shown();
	put(tree + QStringLiteral("/in/diary.txt"), "monday, tuesday");
	CHECK(v.make_version(tree), "a second version was not begun");
	wait_quiet(v);
	CHECK(v.status() == "Version 2 of " + tree + " is made: 1 path(s) changed since the one before." && v.versions().size() == 2,
	      "the second version is not said, or not listed");
	CHECK(v.shown() == below, "a version made took away the paths being read");
	/* THE LIBRARY'S OWN REFUSAL: a store keeps one tree. */
	CHECK(v.make_version(dir.filePath(QStringLiteral("src"))), "a version of another tree was not tried");
	wait_quiet(v);
	CHECK(v.status().contains("keeps those of another folder") && v.versions().size() == 2, "a store took a second tree");
	/* WHAT CANNOT BE READ is listed, unless root reads it all. */
	if (geteuid() != 0) {
		(void)chmod((tree + "/bulk0").toUtf8().constData(), 0);
		CHECK(v.make_version(tree), "a version with a file it may not read was not tried");
		wait_quiet(v);
		CHECK(v.status().contains("Version 3 of") && v.status().contains("could not be read, each listed")
		              && any(v.shown(), "bulk0 | its bytes not read"),
		      "what a version could not read is not listed");
	}
	/* ANOTHER DEVICE'S, pulled here: one made here would take its next's number. */
	QDir().mkpath(kept + QStringLiteral("/incoming"));
	v.refresh();
	wait_quiet(v);
	CHECK(!v.make_version(tree) && v.status().contains("copied from another device") && v.watch_text().isEmpty()
	              && v.watcher().startsWith("Copied from another device"),
	      "a version was made among those copied from another device");
}

/* REFRESHED AT EVERY POLL, sec 2149: nothing chosen or read let go, and what
 * is new taken in. */
static void test_poll(fzn_catalog_view &v, const QTemporaryDir &dir, QStringList &logged)
{
	const QByteArray tree = dir.filePath(QStringLiteral("polled")).toUtf8(), kept = dir.filePath(QStringLiteral("polls")).toUtf8();

	QDir().mkpath(QString::fromUtf8(tree));
	for (int i = 0; i < 3000; i++)
		put(QString::fromUtf8(tree) + QStringLiteral("/p%1").arg(i), "p");
	v.set_store(QString::fromUtf8(kept));
	wait_quiet(v);
	/* NOTHING THERE names what makes a version by no other program's name. */
	for (const auto *l : v.findChildren<QLabel *>())
		CHECK(!l->text().contains(QStringLiteral("fuzznet catalog")), "a command this program may not have is named");
	CHECK(scan(kept, tree) == 1, "fixture: the first version of the polled tree");
	(void)v.refresh();
	wait_quiet(v);
	CHECK(v.versions().size() == 1, "a store made since the last poll is not listed");
	put(QString::fromUtf8(tree) + QStringLiteral("/more"), "m");
	CHECK(scan(kept, tree) == 2, "fixture: the second version of the polled tree");
	(void)v.refresh();
	wait_quiet(v);
	CHECK(v.versions().size() == 2 && v.versions().value(0).startsWith("2 | "), "a version made since is not listed first");
	/* THE OLDER CHOSEN AND BEING READ, a poll at once and each step after. */
	v.choose(1);
	CHECK(v.show_paths(), "the older version's files were not begun");
	put(QString::fromUtf8(tree) + QStringLiteral("/most"), "m");
	CHECK(scan(kept, tree) == 3, "fixture: the third version of the polled tree");
	(void)v.refresh();
	(void)v.refresh();
	wait_quiet(v);
	CHECK(v.status() == "Version 1 holds 3001 path(s)." && v.shown().size() == 3001, "a poll ended the reading under way");
	CHECK(v.versions().size() == 3 && v.versions().value(0).startsWith("3 | "), "a version made while the view read is not listed");
	v.choose_path(7);
	const QStringList facts = v.detail(), rows = v.versions();
	const int said = (int)logged.size();
	(void)v.refresh();
	CHECK(!v.busy() && v.versions() == rows && v.detail() == facts && !facts.isEmpty() && v.shown().size() == 3001,
	      "a poll with nothing new read, or let go of, something");
	CHECK(logged.size() == said, "a poll with nothing new was logged");
	/* WHAT IS CHOSEN IS THE SAME VERSION, two rows lower than it was. */
	CHECK(v.show_paths(), "after the polls no version is chosen");
	wait_quiet(v);
	CHECK(v.status() == "Version 1 holds 3001 path(s).", "after the polls another version is chosen");
	/* A STORE OTHERS CAN READ SINCE is no longer shown. */
	(void)chmod(kept.constData(), 0755);
	(void)v.refresh();
	wait_quiet(v);
	CHECK(v.versions().isEmpty() && v.shown().isEmpty(), "a store that opens otherwise than it did is still shown");
	(void)chmod(kept.constData(), 0700);
	(void)v.refresh();
	wait_quiet(v);
	CHECK(v.versions().size() == 3, "a store put right is not listed again");
	/* THE VERSION CHOSEN IS CHOSEN STILL, the store read from its beginning, sec
	 * 2199: the newest was, under Restore. */
	v.choose(2);
	QFile::rename(QString::fromUtf8(kept), QString::fromUtf8(kept) + ".away");
	(void)v.refresh();
	wait_quiet(v);
	CHECK(v.versions().isEmpty(), "fixture: the store away");
	QFile::rename(QString::fromUtf8(kept) + ".away", QString::fromUtf8(kept));
	(void)v.refresh();
	wait_quiet(v);
	CHECK(v.versions().size() == 3 && v.show_paths(), "a store back again has none of its versions chosen");
	wait_quiet(v);
	CHECK(v.status() == "Version 1 holds 3001 path(s).", "a store back again has another version chosen");
}

/* ONE PATH, sec 2134: all kept of it, what it was, and it alone restored. */
static void test_path(fzn_catalog_view &v, const QTemporaryDir &dir, const QString &store)
{
	const QString out = dir.filePath(QStringLiteral("one"));
	const auto row_of = [&v](const QString &start) {
		const QStringList rows = v.shown();

		for (int i = 0; i < rows.size(); i++)
			if (rows[i].startsWith(start))
				return i;
		return -1;
	};

	QDir().mkpath(out);
	v.set_store(store);
	wait_quiet(v);
	v.choose(0);
	(void)v.show_paths();
	wait_quiet(v);
	CHECK(v.detail().isEmpty(), "a path's facts are shown with none chosen");
	v.choose_path(row_of("a | file"));
	CHECK(v.detail().value(0) == "a" && any(v.detail(), "Type | file") && any(v.detail(), "Size | 14 bytes")
	              && any(v.detail(), "Owner | ", "may read and write it") && any(v.detail(), "Digest | ")
	              && any(v.detail(), "Its bytes | kept with the version"),
	      "all that is kept of a path is not shown");
	/* A NAME WITH A FIND ON: the row under the finger, not the one so many down. */
	v.set_find(QStringLiteral("many/1"));
	v.choose_path(1);
	CHECK(v.detail().value(0) == "many/10", "a path chosen among a find's is another's");
	v.set_find(QString());
	/* RESTORED ALONE, then beside what has its name. */
	v.choose_path(row_of("a | file"));
	CHECK(v.restore_path_to(out), "one path's restore was not begun");
	wait_quiet(v);
	CHECK(read_back(out + "/a") == "second, longer" && QDir(out).entryList(QDir::AllEntries | QDir::NoDotAndDotDot).size() == 1
	              && v.status().startsWith("a of version 4 is made again as " + out + "/a"),
	      "one path was not restored alone, or its end not said");
	put(out + QStringLiteral("/a"), "mine since");
	CHECK(v.restore_path_to(out), "a second restore of one path was not begun");
	wait_quiet(v);
	CHECK(read_back(out + "/a") == "mine since" && read_back(out + "/a (version 4)") == "second, longer",
	      "a path was restored over one there, or not beside it");
	/* A FOLDER WITH ALL IN IT. */
	v.choose_path(row_of("many | folder"));
	CHECK(any(v.detail(), "Owner | ", "may open it, add to it and remove from it"), "a folder's rights are said as a file's");
	CHECK(v.restore_path_to(out), "a folder's restore was not begun");
	wait_quiet(v);
	CHECK(read_back(out + "/many/19") == "19" && !QFile::exists(out + "/sub"), "a folder was not restored with all in it, and no more");
	CHECK(!v.restore_path_to(dir.filePath(QStringLiteral("nowhere"))) && v.status().contains("is not a folder"),
	      "a restore into no folder was begun");
	/* WHAT CHANGED: as it is and as it was, and either restored. */
	v.choose_two(1, 3);
	(void)v.show_changes();
	wait_quiet(v);
	v.choose_path(row_of("a | changed"));
	CHECK(any(v.detail(), "Size | 14 bytes", "before: 5 bytes"), "what a path was before it changed is not shown");
	CHECK(v.restore_path_to(out, true), "the restore of a path as it was, was not begun");
	wait_quiet(v);
	CHECK(read_back(out + "/a (version 1)") == "first", "a path was not restored as it was");
	v.choose_path(row_of("sub/b | gone"));
	CHECK(any(v.detail(), "Size | 3 bytes"), "a path gone is not read from the version that had it");
	CHECK(v.restore_path_to(out), "the restore of a path gone was not begun");
	wait_quiet(v);
	CHECK(read_back(out + "/b") == "bee", "a path gone was not restored from the version that had it");
	/* OVER THE VIEW where there is no room beside, its Back closing it. */
	const QSize was = v.size();
	QPushButton *back = nullptr;
	for (auto *b : v.findChildren<QPushButton *>())
		if (b->accessibleName().startsWith("Close what is kept") || b->accessibleName().startsWith("Back to the paths"))
			back = b;
	v.resize(1000, 900);
	v.show();
	CHECK(back && back->text() == "Close" && back->parentWidget()->width() < v.width(), "the facts are not beside the rows on a desk");
	v.resize(320, 900);
	QCoreApplication::processEvents();
	CHECK(back && back->text() == "Back" && back->parentWidget()->size() == v.size(), "the facts do not cover a phone's screen");
	v.resize(1000, 200);
	QCoreApplication::processEvents();
	CHECK(back && back->text() == "Back" && back->parentWidget()->size() == v.size(), "the facts are squeezed to a line in a low window");
	if (back)
		back->click();
	v.hide();
	v.resize(was);
	CHECK(v.detail().isEmpty() && !v.restore_path_to(out), "a path's facts closed are still acted on");
}

/* A FOLDER CHOSEN in the dialog that `press` opens, `meanwhile` behind it. */
template <typename act> static void in_folder(QPushButton *press, const QString &folder, act meanwhile)
{
	bool met = false;

	QTimer::singleShot(200, press, [&]() {
		auto *d = qobject_cast<QFileDialog *>(QApplication::activeModalWidget());

		if (!d)
			return;
		met = true;
		meanwhile();
		if (auto *typed = d->findChild<QLineEdit *>(QStringLiteral("fileNameEdit")))
			typed->setText(folder);
		static_cast<QDialog *>(d)->accept();
	});
	press->click();
	CHECK(met, "fixture: no dialog for a folder came");
}

static QPushButton *button(const QWidget &v, const QString &words)
{
	for (QPushButton *b : v.findChildren<QPushButton *>())
		if (b->text() == words)
			return b;
	return nullptr;
}

/* WHAT WAS CHOSEN WHEN RESTORE WAS PRESSED, sec 2199, and not what is chosen
 * once the folder is. */
static void test_dialog(fzn_catalog_view &v, const QTemporaryDir &dir)
{
	const QString into = dir.filePath(QStringLiteral("held"));
	QPushButton *restore = button(v, QStringLiteral("Restore..."));

	QDir().mkpath(into);
	CHECK(restore, "fixture: Restore...");
	if (!restore)
		return;
	v.choose(2);
	in_folder(restore, into, [&v]() { v.choose(0); });
	CHECK(!v.restoring() && v.status().startsWith("Nothing is restored") && QDir(into).isEmpty(),
	      "another version chosen behind the dialog was restored");
	v.choose(2);
	in_folder(restore, into, []() {});
	CHECK(v.restoring(), "the version chosen was not restored once its folder was");
	wait_quiet(v);
	CHECK(QFile::exists(into + "/a"), "the version chosen is not in the folder");
	/* AND THE VIEW CLOSED UNDER ITS DIALOG is touched no more. */
	auto *closed = new fzn_catalog_view(node, nullptr);
	bool met = false;

	closed->answer_binary(bnode, nullptr);
	closed->set_store(v.store());
	wait_quiet(*closed);
	closed->choose(0);
	restore = button(*closed, QStringLiteral("Restore..."));
	QTimer::singleShot(200, qApp, [&met, closed]() {
		met = qobject_cast<QFileDialog *>(QApplication::activeModalWidget()) != nullptr;
		delete closed;
	});
	restore->click();
	CHECK(met, "the view closed under its dialog did not end it");
}

/* THE GRANT CHOSEN BEFORE A REFRESH IS THE ONE TAKEN BACK, sec 2199. */
static void test_grant_kept(fzn_catalog_view &v)
{
	QPushButton *back = button(v, QStringLiteral("Take back"));
	QTableWidget *rows = nullptr;

	for (QTableWidget *t : v.findChildren<QTableWidget *>())
		if (back && t->rowCount() == 1 && t->item(0, 0) && t->item(0, 0)->text() == "nas")
			rows = t;
	CHECK(back && rows && grants.size() == 1, "fixture: one grant, and Take back");
	if (!back || !rows)
		return;
	rows->selectRow(0);
	const auto chosen = grants[0];
	auto other = chosen;

	other.first = "/another";
	grants.insert(grants.begin(), other);
	v.refresh();
	back->click();
	CHECK(grants.size() == 1 && grants[0].first == "/another", "a grant that came to its row was taken back for the one chosen");
	grants = { chosen };
	v.refresh();
}

/* A STORE KNOWN BY ITS WATCHER ALONE, sec 2199: its watcher ended, it is shown
 * still, and not the usual place with other versions under Restore. */
static void test_known_by_its_watcher(const QString &store)
{
	watching = true;
	fzn_catalog_view v(node, nullptr);
	QComboBox *which = nullptr;

	v.answer_binary(bnode, nullptr);
	v.refresh();
	wait_quiet(v);
	for (QComboBox *c : v.findChildren<QComboBox *>())
		if (c->accessibleName() == "Where the versions are kept")
			which = c;
	CHECK(which && which->findData(store) > 0, "fixture: the store by its watcher");
	if (which) {
		which->setCurrentIndex(which->findData(store));
		Q_EMIT which->activated(which->currentIndex());
	}
	wait_quiet(v);
	CHECK(v.store() == store && v.versions().size() == 3 && v.watch() && !watching, "fixture: its watcher ended");
	wait_quiet(v);
	CHECK(v.store() == store && v.versions().size() == 3, "its watcher ended, another store was shown");
}

int main(int argc, char **argv)
{
	qputenv("QT_QPA_PLATFORM", "offscreen");
	QApplication app(argc, argv);
	QTemporaryDir dir;
	const QString src = dir.filePath(QStringLiteral("src")), store = dir.filePath(QStringLiteral("store"));

	fzn_hash_monocypher_init(&hash);
	fzn_aead_monocypher_init(&aead);
	fzn_random_system_init(&rng);
	qputenv("XDG_DATA_HOME", dir.filePath(QStringLiteral("xdg")).toUtf8());
	store_dir = store.toUtf8();
	root_dir = src.toUtf8();
	/* THREE VERSIONS: a tree, one file changed and one added, one gone. */
	QDir().mkpath(src + QStringLiteral("/sub"));
	put(src + QStringLiteral("/a"), "first");
	put(src + QStringLiteral("/sub/b"), "bee");
	/* AND TWENTY MORE, so that what changes is a small share and is kept as a delta. */
	QDir().mkpath(src + QStringLiteral("/many"));
	for (int i = 0; i < 20; i++)
		put(src + QStringLiteral("/many/%1").arg(i), QByteArray::number(i));
	CHECK(scan(store_dir, root_dir) == 1, "fixture: the first version");
	put(src + QStringLiteral("/a"), "second, longer");
	put(src + QStringLiteral("/c"), "sea");
	CHECK(scan(store_dir, root_dir) == 2, "fixture: the second version");
	QFile::remove(src + QStringLiteral("/sub/b"));
	CHECK(scan(store_dir, root_dir) == 3, "fixture: the third version");

	fzn_catalog_view v(node, nullptr);
	QStringList logged;
	v.answer_binary(bnode, nullptr);
	v.on_log([&logged](const QString &line) { logged << line; });
	v.resize(900, 680);
	v.show();

	/* THE USUAL PLACE FIRST, empty here, and said so. */
	v.refresh();
	wait_quiet(v);
	CHECK(!v.stores().isEmpty() && v.stores()[0] == dir.filePath(QStringLiteral("xdg")) + "/fuzznet/catalog",
	      "the store the command line keeps by default is not listed first");
	CHECK(v.versions().isEmpty(), "versions were listed where none are kept");

	/* THE STORE CHOSEN: three versions, newest first, how each is kept. */
	v.set_store(store);
	CHECK(v.busy(), "a store's versions were read in one go, holding the window");
	wait_quiet(v);
	const QStringList versions = v.versions();
	CHECK(versions.size() == 3 && versions[0].startsWith("3 | ") && versions[2].startsWith("1 | "),
	      "the versions are not listed newest first");
	CHECK(versions.size() == 3 && versions[2].contains("| 25 |") && versions[2].contains("whole")
	              && versions[1].contains("| 26 |") && versions[1].contains("changes since 1")
	              && versions[0].contains("| 25 |") && versions[0].contains("changes since 2"),
	      "a version's paths, or how it is kept, are not said");
	CHECK(logged.filter("3 version(s)").size() == 1, "the listing's end was not logged");

	/* THE WATCHER'S LINE, and its button begun and ended through the setting. */
	CHECK(v.watcher().startsWith("Not watched") && v.watcher().contains(src) && v.watch_text() == "Watch it",
	      "an unwatched tree is not said, or its button not offered");
	CHECK(v.watch() && watching && asked.filter("catalog/watch/src " + store + " " + src).size() == 1,
	      "watching was not asked of the node as catalog/watch/NAME = STORE ROOT");
	CHECK(v.watcher().startsWith("Watched for 3 hour(s), 3 folder(s)") && v.watch_text() == "Stop watching",
	      "the node's watcher is not said");
	CHECK(v.watch() && !watching, "the watcher was not ended through its setting");
	test_known_by_its_watcher(store);
	CHECK(v.watcher().startsWith("Not watched"), "a watcher ended is still said");
	wait_quiet(v);

	/* A VERSION'S FILES, in steps, and a find among them. */
	v.choose(0);
	CHECK(v.show_paths(), "a version's files were not read");
	CHECK(!v.show_paths(), "a second reading began over the first");
	wait_quiet(v);
	const QStringList files = v.shown();
	CHECK(files.size() == 25 && any(files, "(the top folder) | folder") && any(files, "a | file | 14 bytes")
	              && any(files, "c | file | 3 bytes") && any(files, "sub | folder"),
	      "the files of version 3 are not listed with their type and size");
	CHECK(v.status() == "Version 3 holds 25 path(s).", "the end of the reading is not said");
	v.set_find(QStringLiteral("SUB"));
	CHECK(v.visible_rows() == 1, "the find does not show only the paths holding its words");
	v.set_find(QString());
	CHECK(v.visible_rows() == 25, "a find emptied does not show every path again");

	/* WHAT CHANGED, from version 1 to 3 and from 2 to the one before it. */
	v.choose_two(0, 2);
	CHECK(v.show_changes(), "a comparison was not begun");
	wait_quiet(v);
	const QStringList changes = v.shown();
	CHECK(any(changes, "a | changed", "bytes") && any(changes, "c | added") && any(changes, "sub/b | gone")
	              && v.status() == "5 change(s) from version 1 to 3.",
	      "what changed from 1 to 3 is not listed");
	v.choose(1);
	CHECK(v.show_changes(), "a comparison with the version before was not begun");
	wait_quiet(v);
	CHECK(any(v.shown(), "c | added") && !any(v.shown(), "sub/b"), "version 2 was not compared with version 1");

	test_dialog(v, dir);
	/* RESTORED into an empty folder, on a thread, and never over what is there. */
	const QString out = dir.filePath(QStringLiteral("out"));
	v.choose(2);
	CHECK(!v.restore_to(src) && v.status().contains("is not empty"), "a restore over a folder in use was begun");
	CHECK(v.restore_to(out) && v.restoring(), "a restore was not begun");
	wait_quiet(v);
	{
		QFile f(out + QStringLiteral("/a"));

		CHECK(f.open(QIODevice::ReadOnly) && f.readAll() == "first" && QFile::exists(out + "/sub/b"),
		      "version 1 was not made again");
	}
	CHECK(v.status().startsWith("Version 1 is made again in " + out), "the restore's end is not said");
	/* STOPPED: a version with a file large enough that the restore is still under way. */
	put(src + QStringLiteral("/big"), QByteArray(16 * 1024 * 1024, 'x'));
	CHECK(scan(store_dir, root_dir) == 4, "fixture: the fourth version");
	v.refresh();
	wait_quiet(v);
	v.choose(0);
	CHECK(v.restore_to(dir.filePath(QStringLiteral("stopped"))), "a second restore was not begun");
	v.stop();
	wait_quiet(v);
	CHECK(v.status().startsWith("Stopped"), "a restore stopped is not said stopped");
	CHECK(logged.filter("Stopping the restore").size() == 1, "the stop was not logged");

	/* BETWEEN THIS USER'S DEVICES: a grant given and taken back, a pull to its end. */
	v.show_between(true);
	CHECK(v.hosts() == QStringList{ "nas" }, "this user's other devices are not offered");
	CHECK(v.grant(0, QString()) && v.grants() == QStringList{ "nas | " + src + " | " + store },
	      "a grant of the store's tree was not given, or not listed");
	test_grant_kept(v);
	/* "WATCH IT" WATCHES, sec 2199, begun meanwhile elsewhere or not: read with
	 * the grants, it ended the watch the button did not speak of. */
	watching = true;
	CHECK(v.take_back(0) && v.grants().isEmpty(), "a grant was not taken back");
	CHECK(v.watch_text() == "Stop watching", "a watch begun elsewhere and read is not said on its button");
	watching = false;
	v.refresh();
	/* THE DEVICE CHOSEN GONE, sec 2199: the next is not let copy everything. */
	{
		QPushButton *let = nullptr;
		QComboBox *who = nullptr;

		for (QPushButton *b : v.findChildren<QPushButton *>())
			if (b->text() == "Let it copy")
				let = b;
		for (QComboBox *c : v.findChildren<QComboBox *>())
			if (c->accessibleName() == "The device that may copy them")
				who = c;
		CHECK(let && who && who->currentText() == "nas", "fixture: nas chosen");
		nas_gone = true;
		v.refresh();
		asked.clear();
		if (let && who)
			let->click();
		CHECK(v.hosts() == QStringList{ "phone" } && who && who->currentIndex() < 0 && grants.empty()
		              && asked.filter("binary catalog").isEmpty() && v.status() == "Choose the device that may copy them.",
		      "the device chosen went, and another was let copy the versions");
		nas_gone = false;
		v.refresh();
		CHECK(who && who->currentIndex() < 0, "one more look chose a device by itself");
		if (who)
			who->setCurrentIndex(0);
	}
	busy_pull = true;
	CHECK(!v.pull(0, QStringLiteral("/home"), dir.filePath(QStringLiteral("pulled")))
	              && v.pull_status().contains("another pull is running"),
	      "a pull the node refused is not said in its words");
	busy_pull = false;
	CHECK(!v.pull(0, QStringLiteral("home"), dir.filePath(QStringLiteral("pulled"))), "a pull of no absolute folder was asked");
	CHECK(v.pull(0, QStringLiteral("/home"), dir.filePath(QStringLiteral("pulled"))), "a pull was not asked");
	/* ANOTHER'S PULL, the node keeping one at a time: not taken for this one's end. */
	other_pull = true;
	v.tick();
	CHECK(v.pull_status().startsWith("Asking nas for its newest version of /home"), "another's pull was taken for this one");
	other_pull = false;
	v.tick();
	CHECK(v.pull_status() == "Copying version 4 from nas: 1.0 MB of 4.0 MB.", "a pull under way is not said");
	v.tick();
	CHECK(v.pull_status().startsWith("Version 4 of /home is copied from nas") && !v.stop_pull()
	              && v.store() == dir.filePath(QStringLiteral("pulled")),
	      "a pull's end is not said, or its store not chosen");
	/* STOPPED FROM HERE, sec 2135, what came kept and said so. */
	long_pull = true;
	CHECK(v.pull(0, QStringLiteral("/home"), dir.filePath(QStringLiteral("pulled"))), "a pull to stop was not asked");
	v.tick();
	CHECK(v.stop_pull() && !long_pull && v.pull_status().startsWith("Stopped. What came of /home is kept"),
	      "a pull was not stopped, or not said so");
	stopped_pull = false;
	/* ONE ALREADY RUNNING, not asked by this view: followed, and stopped. */
	long_pull = true;
	v.refresh();
	CHECK(v.pull_status() == "Copying version 4 from another device: 1.0 MB of 4.0 MB.", "a pull running already is not followed");
	CHECK(v.stop_pull() && v.pull_status().startsWith("Stopped."), "a pull found running was not stopped");
	stopped_pull = false;
	/* THE NODE STARTED AGAIN has forgotten it: over, and not waited for. */
	long_pull = true;
	CHECK(v.pull(0, QStringLiteral("/home"), dir.filePath(QStringLiteral("pulled"))), "a pull to be forgotten was not asked");
	forgot_pull = true;
	v.tick();
	CHECK(v.pull_status().contains("the node was started again") && !v.stop_pull(), "a pull the node forgot is still waited for");
	long_pull = false;
	v.show_between(false);
	test_facts();
	test_make(v, dir, logged);
	test_path(v, dir, store);
	test_poll(v, dir, logged);
	v.set_store(store);
	wait_quiet(v);
	v.choose(0);
	(void)v.show_paths();
	wait_quiet(v);
	fzn_test_shot(&v, "catalog_view");
	v.choose_path(1);
	fzn_test_shot(&v, "catalog_view_path");
	v.close_detail();
	v.choose_two(1, 3);
	(void)v.show_changes();
	wait_quiet(v);
	v.choose_path(1);
	fzn_test_shot(&v, "catalog_view_change");
	v.close_detail();

	/* A STORE OTHERS COULD READ is not read. */
	(void)chmod(store_dir.constData(), 0755);
	v.set_store(dir.filePath(QStringLiteral("xdg")));
	v.set_store(store);
	wait_quiet(v);
	CHECK(v.versions().isEmpty() && logged.filter("is not read: others could read").size() >= 1,
	      "a store others could read was read");
	(void)chmod(store_dir.constData(), 0700);

	/* A NODE THAT KEEPS NO CATALOGS: the store is read all the same. */
	too_old = true;
	v.refresh();
	wait_quiet(v);
	CHECK(v.versions().size() == 4 && v.watcher().startsWith("Not watched"), "a node without catalogs kept the store from being read");
	printf("catalog_view_test: %d checks, %d failure(s)\n", checks, failures);
	return failures != 0;
}
