/* The file catalog's view, sec 2114, over a store this test makes with the library and a
 * scripted node: the versions listed newest first, how each is kept, the watcher's line and
 * its button, a version's files and a find among them, what changed between two, a
 * restore into an empty folder and one stopped, a store others could read refused, and,
 * between this user's devices, a grant given and taken back and a pull followed to its end. */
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
#include <QDir>
#include <QElapsedTimer>
#include <QFile>
#include <QTemporaryDir>

#include <stdio.h>
#include <string.h>
#include <sys/stat.h>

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

#define NAS "2222222222222222222222222222222222222222222222222222222222222222"

static QStringList asked;
static bool watching, too_old, busy_pull, other_pull;
static int pull_ticks;
static QByteArray store_dir, root_dir, pull_root, pull_into;
static std::vector<std::pair<QByteArray, QByteArray>> grants; /* root, store */

static size_t node(void *, const char *line, char *reply, size_t cap)
{
	const QByteArray l(line);
	QByteArray r = "unsupported";

	asked << QString::fromUtf8(l);
	if (l.startsWith("list sibling"))
		r = "ok 1 0 " NAS ",10.0.0.2:4000,paired,3,nas";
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
	case FZN_CATALOG_SYNC_OP_PULL_STATE: {
		const int stage = other_pull ? FZN_CATALOG_SYNC_PULL_STAGE_DONE
		                  : pull_ticks++ == 0 ? FZN_CATALOG_SYNC_PULL_STAGE_PIECES
		                                      : FZN_CATALOG_SYNC_PULL_STAGE_DONE;
		const QByteArray root = other_pull ? QByteArray("/srv/other") : pull_root;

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
	while (v.busy() && t.elapsed() < 30000)
		QCoreApplication::processEvents(QEventLoop::AllEvents, 50);
}

static bool any(const QStringList &rows, const QString &start, const QString &holds = QString())
{
	for (const QString &r : rows)
		if (r.startsWith(start) && r.contains(holds))
			return true;
	return false;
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
	CHECK(v.take_back(0) && v.grants().isEmpty(), "a grant was not taken back");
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
	CHECK(v.pull_status().startsWith("Version 4 of /home is copied from nas")
	              && v.store() == dir.filePath(QStringLiteral("pulled")),
	      "a pull's end is not said, or its store not chosen");
	v.set_store(store);
	wait_quiet(v);
	v.choose(0);
	(void)v.show_paths();
	wait_quiet(v);
	fzn_test_shot(&v, "catalog_view");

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
